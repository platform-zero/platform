#!/usr/bin/env python3
"""Verify the media ABI receipt and insert two reviewed OCI pins in a new source copy."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import stat
import tarfile

CODE = Path('compiler/src/main/kotlin/net/datamancy/platform/CanonicalGuestCompiler.kt')
DERIVE = Path('graph/components/jellyfin/oci/sso/derive-full.py')
SCOPED_CONFIG = '53ce948c63c3fffab681fac9ff6bf24fb553264df1b0fc8c3a0418de747446f8'
SCOPED_MANIFEST = '46729bbf48280456df04164ac3e64654aef1cedee8bb59572603662601a7bef9'
ADAPTER = 'P0.Media.Sso.dll'
REVIEWED_ADAPTER = '044d91818cc6ad001144bcb64a09ef26f43f47a4f852c917931d2baf528d68ac'
LOCAL_AUTH_LAYER = 'sha256:d12773551e933c68db3acdc778fa94d6b894ed2bf2ec81bb97f716819a48a9cf'
PREFIX = 'opt/p0/jellyfin/P0Media_1.0.0.0/'
HEX = r'[0-9a-f]{64}'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def abi_receipt(log, files, pins):
    require(log.is_file() and not log.is_symlink() and log.stat().st_size < 65536, 'invalid ABI log')
    require({p.name for p in files.iterdir()} == pins.keys(), 'unexpected ABI plugin directory')
    # Build logs can contain non-receipt lines. Only the complete fixed output
    # vocabulary is accepted, with exactly one entry for each staged binary.
    entries = {}
    for line in log.read_text().splitlines():
        m = re.fullmatch(fr'({HEX}) ([A-Za-z0-9_.-]+)', line)
        if not m:
            continue
        sha, name = m.groups()
        require(name in pins and name not in entries, 'unexpected ABI receipt entry')
        path = files / name
        meta = path.lstat()
        require(stat.S_ISREG(meta.st_mode) and 0 < meta.st_size < 2**22, 'invalid ABI file')
        require(digest(path) == sha, 'ABI file differs from compiler receipt')
        require((sha != pins[name]) if name == ADAPTER else (sha == pins[name]), 'unexpected plugin or dependency change')
        entries[name] = sha
    require(entries.keys() == pins.keys(), 'incomplete ABI receipt')
    return entries


def update_compiler(code, manifest, config):
    require(all(re.fullmatch(HEX, s) for s in (manifest, config)), 'invalid OCI digest')
    require(manifest != SCOPED_MANIFEST and config != SCOPED_CONFIG, 'missing distinct full-stack OCI pin')
    marker = 'error("Full-stack Jellyfin candidate is unsealed; see graph/components/jellyfin/oci/sso/README.md")'
    old = f'''                    val (config, manifest) = if (selected.fullStack)
                        {marker}
                    else "{SCOPED_CONFIG}" to "{SCOPED_MANIFEST}"
                    require(media.matchesGuestPin(config, manifest)) {{ "Wrong Jellyfin SSO image" }}'''
    require(code.count(old) == 1 and code.count(marker) == 1 and code.count('else GuestJellyfinPlayback.requireCandidate(media)') == 1,
            'unrecognized Jellyfin compiler guard')
    return code.replace(old, old.replace(marker, f'"{config}" to "{manifest}"'))


def prior_layers(base, old_layer, pins):
    with tarfile.open(base, 'r:') as archive:
        entry, = json.load(archive.extractfile('index.json'))['manifests']
        require(entry['digest'] == 'sha256:' + SCOPED_MANIFEST, 'unexpected playback predecessor')
        def blob(descriptor, cap):
            label = descriptor['digest']
            require(re.fullmatch(fr'sha256:{HEX}', label), 'invalid prior descriptor')
            item = archive.getmember('blobs/sha256/' + label[7:])
            require(item.isfile() and item.size == descriptor['size'] and 0 < item.size <= cap, 'invalid prior blob')
            data = archive.extractfile(item).read()
            require(hashlib.sha256(data).hexdigest() == label[7:], 'prior blob digest changed')
            return data
        manifest = json.loads(blob(entry, 32768))
        layers = manifest['layers']
        require(len(layers) == 12 and layers[-1]['digest'] == old_layer and layers[-2]['digest'] == LOCAL_AUTH_LAYER,
                'unexpected prior Jellyfin layer order')
        with gzip.GzipFile(fileobj=io.BytesIO(blob(layers[-1], 8 << 20))) as f:
            raw = f.read(16 << 20)
            require(len(raw) < 16 << 20, 'old plugin layer too large')
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as old:
            items = old.getmembers()
            require(len(items) == len(pins) and {p.name for p in items} == {PREFIX+n for n in pins}, 'old layer has unexpected entries')
            for item in items:
                require(item.isfile() and 0 < item.size < 2**22, 'old layer not exclusively fixed plugin files')
                require(hashlib.file_digest(old.extractfile(item), 'sha256').hexdigest() == pins[item.name.removeprefix(PREFIX)],
                        'old plugin content differs from reviewed pin')
        return layers[:-1]


def main(source, build_src, abi, inventory, out):
    require((abi/'abi.exit').read_text() == '0\n', 'ABI did not pass')
    build_files = source/DERIVE.parent
    def compiler_inputs(root):
        return {p.name for p in root.glob('*.cs')} | {'build-plugin.py', 'derive.py', 'tests/IssuerChecks.cs'}
    require(compiler_inputs(build_files) == compiler_inputs(build_src), 'unrecognized ABI source layout')
    for name in compiler_inputs(build_src) | {'../derive.py'}:
        require((build_src/name).read_bytes() == (build_files/name).read_bytes(), 'ABI source differs from compile source')
    scope = runpy.run_path(str(source/DERIVE))
    require((scope['BASE'], scope['CONFIG']) == (SCOPED_MANIFEST, SCOPED_CONFIG), 'wrong playback predecessor')
    plugin = abi/'plugin'
    reviewed = abi_receipt(abi/'abi.log', plugin, scope['PINS'])
    require(reviewed[ADAPTER] == REVIEWED_ADAPTER, 'unexpected reviewed adapter digest')
    source_guard = source/CODE
    # Check source anchoring before writing any derivative.
    update_compiler(source_guard.read_text(), '1'*64, '2'*64)
    with (out/'plugin-digests.json').open('x') as f:
        json.dump(reviewed, f, indent=2, sort_keys=True)
        f.write('\n')
    image = inventory/'jellyfin.oci'
    original_layers = prior_layers(image, scope['OLD_LAYER'], scope['PINS'])
    scope['build'](image, plugin, out/'jellyfin.oci', out/'plugin-digests.json')
    with tarfile.open(out/'jellyfin.oci', 'r:') as archive:
        entry, = json.load(archive.extractfile('index.json'))['manifests']
        manifest = entry['digest'].removeprefix('sha256:')
        mf = archive.extractfile(f'blobs/sha256/{manifest}').read()
        require(hashlib.sha256(mf).hexdigest() == manifest, 'new media manifest mismatch')
        replacement = json.loads(mf)
        require(replacement['layers'][:-1] == original_layers, 'non-plugin layer changed')
        config = replacement['config']['digest'].removeprefix('sha256:')
        cf = archive.extractfile(f'blobs/sha256/{config}').read()
        require(hashlib.sha256(cf).hexdigest() == config, 'new media config mismatch')
    successor = update_compiler(source_guard.read_text(), manifest, config)
    # No work is admitted against this source until all outputs and assembly exit are present.
    staged = source_guard.with_suffix('.media-seal.tmp')
    with staged.open('x') as f:
        f.write(successor)
    staged.replace(source_guard)
    with (out/'media-oci.json').open('x') as f:
        json.dump(dict(manifest=manifest, config=config, archive=digest(out/'jellyfin.oci')), f, indent=2)
        f.write('\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'build_src', 'abi', 'inventory', 'out'):
        parser.add_argument(name, type=Path)
    os.umask(0o077)
    main(**vars(parser.parse_args()))

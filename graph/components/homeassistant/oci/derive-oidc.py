#!/usr/bin/env python3
"""Package the reviewed auth_oidc release in the pinned HA Core OCI archive, offline.

This does not activate a provider, change the upstream Core tree, or provision users.
The SSO-only config initializer must opt in on a fresh site. No package manager runs.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import tarfile
import tempfile
import zipfile

BASE = '21935614df6d9f24f680a1ef749f0570d2d6b7936c606c0a44253ae875865c04'
CONFIG = '8e7d93e48bed8980ec6924f8620928efa3bf981e3d33aa3be047944f37c6cd3a'
RELEASE = 'b0d27b8128ccc9bdca9f0962fd5fa44c5c790c34fa6c01851b73a8ac4b43a0fb'
LICENSE = 'dcd270a1c467575e50ba1ccec34a2bb977efe7a2b0f497ccfc30fa7b6758f591'
ROOT = 'opt/p0/homeassistant'
MANIFEST = 'application/vnd.oci.image.manifest.v1+json'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def put(archive, path, data):
    entry = tarfile.TarInfo(path)
    entry.mode = 0o644
    entry.size = len(data)
    archive.addfile(entry, io.BytesIO(data))


def component_layer(release, license_path):
    data = release.read_bytes()
    notice = license_path.read_bytes()
    require(sha(data) == RELEASE and sha(notice) == LICENSE, 'unexpected component release or license')
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as z, tarfile.open(fileobj=buf, mode='w:', format=tarfile.USTAR_FORMAT) as out:
        names = sorted(x.filename for x in z.infolist() if not x.is_dir())
        require(len(names) == len(set(names)) and {'manifest.json', 'static/style.css'} <= set(names), 'invalid component archive')
        for name in names:
            path = PurePosixPath(name)
            require(not path.is_absolute() and '..' not in path.parts and str(path) == name, 'unsafe component path')
            put(out, f'{ROOT}/auth_oidc/{name}', z.read(name))
        put(out, f'{ROOT}/auth_oidc/LICENSE.md', notice)
    return buf.getvalue()


def derive(base, release, license_path, output):
    require(not os.path.lexists(output), 'output must be new')
    raw = component_layer(release, license_path)
    with tarfile.open(base, 'r:') as source, tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        def blob(desc):
            algorithm, hexdigest = desc['digest'].split(':')
            require(algorithm == 'sha256' and len(hexdigest) == 64 and all(c in '0123456789abcdef' for c in hexdigest), 'invalid digest')
            member = source.getmember('blobs/sha256/' + hexdigest)
            require(member.isfile() and member.size == desc['size'], 'invalid blob size or type')
            return source.extractfile(member)

        def read(desc):
            with blob(desc) as f:
                data = f.read()
            require('sha256:' + sha(data) == desc['digest'], 'wrong descriptor digest')
            return data

        index = json.load(source.extractfile('index.json'))
        original, = index['manifests']
        require(original['digest'] == 'sha256:' + BASE and original['mediaType'] == MANIFEST, 'unexpected HA Core base')
        manifest = json.loads(read(original))
        require(manifest['config']['digest'] == 'sha256:' + CONFIG, 'unexpected HA Core config')
        cfg = json.loads(read(manifest['config']))
        require((cfg['os'], cfg['architecture']) == ('linux', 'amd64'), 'unexpected HA Core platform')
        layers = list(manifest['layers'])
        cfg['rootfs']['diff_ids'].append('sha256:' + sha(raw))
        cfg['history'].append({'created_by': 'P0: package pinned auth_oidc v1.4.0 for explicit SSO-only commissioning'})
        config = encode(cfg)
        manifest['config'].update(size=len(config), digest='sha256:' + sha(config))
        manifest['layers'].append({'mediaType': 'application/vnd.oci.image.layer.v1.tar', 'size': len(raw), 'digest': 'sha256:' + sha(raw)})
        result = encode(manifest)
        original.update(size=len(result), digest='sha256:' + sha(result))
        candidate = Path(tmp) / 'candidate.oci'
        with tarfile.open(candidate, 'w:', format=tarfile.USTAR_FORMAT) as out:
            # Like the upstream OCI archive, declare parents before blobs. The
            # pinned rootless skopeo cannot restore ownership on implied parents.
            for directory in ('blobs', 'blobs/sha256'):
                entry = tarfile.TarInfo(directory)
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o700
                out.addfile(entry)
            put(out, 'oci-layout', encode({'imageLayoutVersion': '1.0.0'}))
            put(out, 'index.json', encode(index))
            for desc in layers:
                with blob(desc) as f:
                    require('sha256:' + hashlib.file_digest(f, 'sha256').hexdigest() == desc['digest'], 'wrong HA base layer digest')
                    f.seek(0)
                    info = tarfile.TarInfo('blobs/' + desc['digest'].replace(':', '/'))
                    info.size = desc['size']
                    out.addfile(info, f)
            for data in (raw, config, result):
                put(out, 'blobs/sha256/' + sha(data), data)
        os.link(candidate, output)
    return {'config': sha(config), 'manifest': sha(result), 'component': RELEASE}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('base', 'release', 'license_path', 'output'):
        parser.add_argument(field, type=Path)
    os.umask(0o077)
    print(json.dumps(derive(**vars(parser.parse_args())), sort_keys=True))

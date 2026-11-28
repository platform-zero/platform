#!/usr/bin/env python3
"""Acquire or independently verify exactly the public r1 inputs (no build or host container store)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory

RECIPE = Path(__file__).resolve().parent
GIB = 1 << 30


def require(condition, what):
    if not condition:
        raise SystemExit(f'p0-postgres-timescale: {what}')


def check_file(root, entry):
    path = root / entry['name']
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= entry['maxBytes'],
            f'invalid input size or type: {path.name}')
    with path.open('rb') as inp:
        require(hashlib.file_digest(inp, 'sha256').hexdigest() == entry['sha256'], f'wrong hash: {path.name}')


def check_oci(path, entry):
    require(path.is_file() and not path.is_symlink(), f'not a standalone OCI archive: {path.name}')
    manifest_id = entry['ref'].split('@', 1)[1]
    with tarfile.open(path, 'r:') as tar:
        members = []
        for member in tar:
            require(len(members) < 128, 'oversized archive inventory')
            members.append(member)
        require(len({m.name for m in members}) == len(members), 'duplicate archive member')
        for member in members:
            require(member.isdir() and member.name in ('blobs', 'blobs/sha256') or member.isfile() and (
                member.name in ('index.json', 'oci-layout') or re.fullmatch(r'blobs/sha256/[0-9a-f]{64}', member.name)),
                f'unexpected OCI member {member.name}')

        def read_json(name):
            member = tar.getmember(name)
            require(member.isfile() and member.size <= 65536, 'unexpected JSON descriptor size')
            return json.load(tar.extractfile(member))

        def blob(digest, size=None):
            name = digest.replace(':', '/', 1)
            member = tar.getmember('blobs/' + name)
            require(member.isfile() and (size is None or member.size == size), f'wrong size: {digest}')
            with tar.extractfile(member) as inp:
                require('sha256:' + hashlib.file_digest(inp, 'sha256').hexdigest() == digest, f'wrong blob: {digest}')
            return member.name

        require(read_json('oci-layout') == {'imageLayoutVersion': '1.0.0'}, 'invalid OCI layout')
        manifests = read_json('index.json')['manifests']
        require(len(manifests) == 1 and manifests[0]['digest'] == manifest_id, 'wrong OCI platform manifest')
        manifest = read_json(blob(manifest_id, manifests[0]['size']))
        require(manifest['config']['digest'] == entry['config'], 'config identity mismatch')
        config = read_json(blob(entry['config'], manifest['config']['size']))
        require((config['os'], config['architecture']) == ('linux', 'amd64'), 'input is not linux/amd64')
        if 'diffIds' in entry:
            require(config['rootfs']['diff_ids'] == entry['diffIds'], 'base diff IDs mismatch')
        require([{k: x[k] for k in ('digest', 'size')} for x in manifest['layers']] == entry['layers'], 'layer closure mismatch')
        expected = {'oci-layout', 'index.json', 'blobs/' + manifest_id.replace(':', '/'), 'blobs/' + entry['config'].replace(':', '/')}
        for layer in entry['layers']:
            expected.add(blob(layer['digest'], layer['size']))
        require({m.name for m in members if m.isfile()} == expected, 'undeclared blobs')
        return manifest, config


def verify(root, lock):
    for entry in lock['files']:
        check_file(root, entry)
    for name, entry in lock['images'].items():
        check_oci(root / (name + '.oci'), entry)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    lock = json.loads((RECIPE / 'inputs.lock.json').read_text())
    require(lock['schemaVersion'] == 1 and lock['platform'] == 'linux/amd64', 'unsupported lock')
    os.umask(0o077)
    dest = args.directory.absolute()
    if args.verify:
        verify(dest, lock)
    else:
        require(dest.parent.is_dir() and not os.path.lexists(dest), 'destination must be new with an existing parent')
        available = shutil.disk_usage(dest.parent).free
        require(available >= 83 * GIB, f'acquisition needs 83 GiB available (80 GiB reserve); available={available} bytes')
        with TemporaryDirectory(prefix='.p0-inputs.', dir=dest.parent) as tmp:
            root = Path(tmp)
            auth = root / 'anonymous.json'
            auth.write_text('{"auths":{}}\n')
            for entry in lock['files']:
                subprocess.run(['curl', '-q', '--fail', '--silent', '--show-error', '--proto', '=https', '--max-time', '180',
                                '--max-filesize', str(entry['maxBytes']), '--output', str(root / entry['name']), entry['url']], check=True)
                check_file(root, entry)
            for name, entry in lock['images'].items():
                output = root / (name + '.oci')
                subprocess.run(['skopeo', 'copy', '--src-authfile', str(auth), '--preserve-digests',
                                'docker://' + entry['ref'], 'oci-archive:' + str(output), '--image-parallel-copies', '1'],
                               check=True, timeout=600, env={**os.environ, 'TMPDIR': tmp})
                check_oci(output, entry)
            # Directory creation fails if someone supplied the target while we downloaded.
            dest.mkdir(mode=0o700)
            for path in [root / item['name'] for item in lock['files']] + [root / (n + '.oci') for n in lock['images']]:
                path.rename(dest / path.name)
    print('verified exact linux/amd64 build inputs and archive closure')


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Fetch explicit unmodified linux/amd64 candidates by immutable registry digest, never via a daemon."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import tarfile
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def preserve_config(archive, source):
    """OCI conversion can strip Docker's Healthcheck extension. Retain exact source config."""
    def digest(data):
        return hashlib.sha256(data).hexdigest()

    def encode(value):
        return json.dumps(value, separators=(',', ':')).encode()

    with tarfile.open(archive) as inp, tarfile.open(archive.with_suffix('.new'), 'w') as out:
        def read(name):
            return inp.extractfile(name).read()

        def emit(name, data):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            out.addfile(info, io.BytesIO(data))

        index = json.loads(read('index.json'))
        manifest_ref, = index['manifests']
        old_manifest = 'blobs/' + manifest_ref['digest'].replace(':', '/')
        manifest = json.loads(read(old_manifest))
        old_config = 'blobs/' + manifest['config']['digest'].replace(':', '/')
        if json.loads(read(old_config))['rootfs'] != json.loads(source)['rootfs']:
            raise ValueError('converted filesystem differs from pinned image')
        manifest['config'].update(digest='sha256:' + digest(source), size=len(source))
        encoded = encode(manifest)
        manifest_ref.update(digest='sha256:' + digest(encoded), size=len(encoded))
        for member in inp:
            if member.name not in {'index.json', old_config, old_manifest}:
                out.addfile(member, inp.extractfile(member) if member.isfile() else None)
        emit('blobs/sha256/' + digest(source), source)
        emit('blobs/sha256/' + digest(encoded), encoded)
        emit('index.json', encode(index))
    archive.with_suffix('.new').replace(archive)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inventory', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('products', nargs='+')
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--skopeo', default='skopeo')
    args = parser.parse_args()
    images = {i['product']: i for i in json.loads(args.inventory.read_text())['images']}
    args.output.mkdir(parents=True, exist_ok=True)

    def acquire(name):
        if not re.fullmatch('[a-z0-9][a-z0-9-]*', name):
            raise ValueError(name)
        record = images[name]
        ref = record['pinnedImage']
        if not re.fullmatch(r'[^@\s]+@sha256:[0-9a-f]{64}', ref) or ref.startswith('localhost/'):
            raise ValueError(f'not a public pinned registry source: {ref}')
        dest = args.output / (name + '.oci')

        def verify(path):
            raw = subprocess.check_output([args.skopeo, 'inspect', '--raw', '--config', 'oci-archive:' + str(path)])
            cfg = json.loads(raw)
            if (cfg['os'], cfg['architecture']) != ('linux', 'amd64') or hashlib.sha256(raw).hexdigest() != record['imageId'].removeprefix('sha256:'):
                raise ValueError(f'{name}: config differs from inventory or is not linux/amd64')

        if dest.exists():
            verify(dest)
        else:
            with tempfile.TemporaryDirectory(dir=args.output, prefix='.fetch-' + name + '-') as tmp:
                archive = Path(tmp) / 'image.oci'
                subprocess.run([args.skopeo, '--override-os', 'linux', '--override-arch', 'amd64', 'copy', '--format', 'oci', 'docker://' + ref, 'oci-archive:' + str(archive)], check=True)
                try:
                    verify(archive)
                except ValueError:
                    source = subprocess.check_output([args.skopeo, '--override-os', 'linux', '--override-arch', 'amd64', 'inspect', '--raw', '--config', 'docker://' + ref])
                    if hashlib.sha256(source).hexdigest() != record['imageId'].removeprefix('sha256:'):
                        raise ValueError(f'{name}: upstream config differs from inventory')
                    preserve_config(archive, source)
                    verify(archive)
                os.link(archive, dest)
        print(f'VERIFIED {name} {record["imageId"]}', flush=True)

    failed = []
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        tasks = [(n, pool.submit(acquire, n)) for n in dict.fromkeys(args.products)]
        for name, task in tasks:
            try:
                task.result()
            except Exception as exc:
                print(f'FAILED {name}: {exc}', flush=True)
                failed.append(name)
    return bool(failed)


if __name__ == '__main__':
    raise SystemExit(main())

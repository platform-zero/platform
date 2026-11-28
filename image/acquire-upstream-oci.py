#!/usr/bin/env python3
"""Fetch explicit unmodified linux/amd64 candidates by immutable registry digest, never via a daemon."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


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

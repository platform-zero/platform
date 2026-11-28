#!/usr/bin/env python3
"""Acquire the exact locked Debian worker inputs; no APT state or host installs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from acquire import RECIPE, GIB, require


def fetch(url, path, size, sha256, sha512=None):
    subprocess.run(['curl', '-q', '--fail', '--silent', '--show-error', '--location', '--proto', '=https',
                    '--proto-redir', '=https', '--max-time', '180', '--max-filesize', str(size), '--output', path, url], check=True)
    require(path.stat().st_size == size, f'wrong download size: {path.name}')
    for algorithm, expected in [('sha256', sha256), ('sha512', sha512)]:
        if expected is not None:
            with path.open('rb') as f:
                require(hashlib.file_digest(f, algorithm).hexdigest() == expected, f'wrong {algorithm}: {path.name}')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory', type=Path)
    a = p.parse_args()
    out = a.directory.absolute()
    os.umask(0o077)
    require(out.parent.is_dir() and not os.path.lexists(out), 'expected a new worker input directory with existing parent')
    require(shutil.disk_usage(out.parent).free >= 82 * GIB, 'need 82 GiB available (80 GiB reserve)')
    lock = json.loads((RECIPE / 'worker-media.lock.json').read_bytes())
    require(lock['schemaVersion'] == 1, 'unsupported media lock')
    with TemporaryDirectory(dir=out.parent, prefix='.worker-media.') as tmp:
        root = Path(tmp)
        debs = root / 'debs'
        debs.mkdir()
        cloud = lock['cloud']
        fetch(cloud['url'], root / 'base.qcow2', cloud['bytes'], cloud['sha256'], cloud['sha512'])
        repository = lock['debian']
        def package(entry):
            fetch(repository['mirror'] + entry['path'], debs / entry['name'], entry['bytes'], entry['sha256'])
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(package, repository['packages']))
        out.mkdir()
        (root / 'base.qcow2').rename(out / 'base.qcow2')
        debs.rename(out / 'debs')
    print('verified immutable Debian cloud image and Debian package closure')


if __name__ == '__main__':
    main()

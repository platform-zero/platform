#!/usr/bin/env python3
"""Download Debian worker inputs from the recorded sources; no APT state or host installs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from acquire import RECIPE, require


def fetch(url, path):
    subprocess.run(['curl', '-q', '--fail', '--silent', '--show-error', '--location', '--proto', '=https',
                    '--proto-redir', '=https', '--output', path, url], check=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory', type=Path)
    a = p.parse_args()
    out = a.directory.absolute()
    os.umask(0o077)
    require(out.parent.is_dir() and not os.path.lexists(out), 'expected a new worker input directory with existing parent')
    lock = json.loads((RECIPE / 'worker-media.lock.json').read_bytes())
    require(lock['schemaVersion'] == 1, 'unsupported media lock')
    with TemporaryDirectory(dir=out.parent, prefix='.worker-media.') as tmp:
        root = Path(tmp)
        debs = root / 'debs'
        debs.mkdir()
        cloud = lock['cloud']
        fetch(cloud['url'], root / 'base.qcow2')
        repository = lock['debian']
        def package(entry):
            fetch(repository['mirror'] + entry['path'], debs / entry['name'])
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(package, repository['packages']))
        out.mkdir()
        (root / 'base.qcow2').rename(out / 'base.qcow2')
        debs.rename(out / 'debs')
    print(f'acquired Debian worker media in {out}')


if __name__ == '__main__':
    main()

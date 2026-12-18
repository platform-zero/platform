#!/usr/bin/env python3
"""Opt-in upstream search on one new, disposable SEARCH1 SSO site. Not a scored case."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from types import SimpleNamespace

from PIL import Image

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / 'journey_core'))
from disposable_vm import fixture
from review import collect


def private(path):
    meta = path.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or stat.S_IMODE(meta.st_mode) != 0o700:
        raise ValueError('expected a private owner-only directory')
    return path.resolve(strict=True)


def verify(path, image):
    meta = path.lstat()
    if (not stat.S_ISREG(meta.st_mode) or stat.S_IMODE(meta.st_mode) != 0o600 or meta.st_uid != os.getuid()
            or meta.st_nlink != 1 or hashlib.sha256(path.read_bytes()).hexdigest() != image['sha256']):
        raise RuntimeError('invalid private screenshot')
    with Image.open(path, formats=['PNG']) as png:
        if png.size != (1920, 1080) or png.size != (image['width'], image['height']):
            raise RuntimeError('wrong review resolution')
        png.verify()
    with Image.open(path, formats=['PNG']) as png:
        png.load()
        if png.convert('L').getcolors(maxcolors=15) is not None:
            raise RuntimeError('blank review')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path, help='existing private directory under /mnt/stack')
    parser.add_argument('output', type=Path, help='new directory under a private parent')
    catalog = HERE.parents[2]/'compiler/src/main/resources/runtime/searxng-engines.json'
    tabs = [tab for tab in json.loads(catalog.read_bytes())['tabs'] if tab != 'general']
    parser.add_argument('--showcase', nargs='*', choices=tabs, metavar='TAB',
                        help='extra public queries on selected tabs (no names: all specialty tabs)')
    args = parser.parse_args()
    extra = tabs if args.showcase == [] else (args.showcase or [])
    os.umask(0o077)
    if any(k.startswith(('PW_', 'PLAYWRIGHT_', 'DEBUG')) or k in ('SSLKEYLOGFILE', 'NODE_OPTIONS') for k in os.environ):
        raise ValueError('use a clean disposable browser environment without tracing')
    scratch = private(args.scratch)
    if not scratch.is_relative_to('/mnt/stack') or os.geteuid() == 0:
        raise ValueError('use an unprivileged private VM scratch directory on /mnt/stack')
    available = int(next(line.split()[1] for line in Path('/proc/meminfo').read_text().splitlines()
                         if line.startswith('MemAvailable:')))
    if available < (40 << 20) or shutil.disk_usage(scratch).free < (178 << 30):
        raise RuntimeError('insufficient host memory or scratch disk headroom')
    image = args.image.resolve(strict=True)
    if any(c in str(image) + str(scratch) for c in ',\r\n'):
        raise ValueError('unsafe QEMU path')
    output = private(args.output.parent) / args.output.name
    output.mkdir(mode=0o700)
    site = SimpleNamespace(review_dir=output/'screenshots', review_image=None)
    site.review_dir.mkdir(mode=0o700)
    with fixture(image, scratch, 'searxng', search_web=True) as env:
        env.update(PW_REVIEW_KIND='web', PW_JOURNEY_SITE='scoped-arpa')
        subprocess.run(['node', HERE/'real-web.cjs', *extra], env=env, timeout=300, check=True)
        collect(site, ('searxng', 'real-web'), 0, env['PW_SITE'])
        if not site.review_image:
            raise RuntimeError('missing private results review')
        path = output/site.review_image['file']
        try:
            verify(path, site.review_image)
        except Exception:
            path.unlink(missing_ok=True)
            raise
    print(json.dumps({**site.review_image, 'file':str(path)}, sort_keys=True))


if __name__ == '__main__':
    main()

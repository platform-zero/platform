#!/usr/bin/env python3
"""Exercise handbook publishing, discovery and revision history on a fresh Wiki.js site."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'seafile'))
from vm import fixture

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct',action='store_true')
    parser.add_argument('--v3',action='store_true',help='use the shipped Wiki.js 3 browser UI')
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    args = parser.parse_args()
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), 'wiki-direct' if args.direct else 'wikijs') as env:
        subprocess.run(['node', HERE/('web-v3.cjs' if args.v3 else 'web.cjs')], env=env, check=True, timeout=420 if args.v3 else 360)

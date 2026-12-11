#!/usr/bin/env python3
"""Run the SOGo draft journey on a new private site."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'seafile'))
from vm import fixture

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sso',action='store_true'); p.add_argument('image', type=Path); p.add_argument('scratch', type=Path)
    args = p.parse_args()
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), 'sogo-sso' if args.sso else 'sogo') as env:
        subprocess.run(['node', HERE/'web.cjs'], env=env, check=True, timeout=300)

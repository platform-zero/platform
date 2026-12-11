#!/usr/bin/env python3
"""Send and retrieve one original local message through SOGo on a new private site."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'seafile'))
from vm import fixture

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image', type=Path); p.add_argument('scratch', type=Path)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--direct', action='store_true'); mode.add_argument('--sso', action='store_true')
    args = p.parse_args()
    suite = 'localmail-sso' if args.sso else 'localmail-direct' if args.direct else 'localmail'
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), suite) as env:
        subprocess.run(['node', HERE/'web.cjs'], env=env, check=True, timeout=420)

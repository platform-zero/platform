#!/usr/bin/env python3
"""Run the DoneTick browser journey on one newly commissioned CHORE1 site."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'seafile'))
from vm import fixture

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--sso', action='store_true', help='require the generated subject-bound app entry')
    mode.add_argument('--direct', action='store_true', help='require a generated issuer-free native roster')
    args = parser.parse_args()
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), 'donetick-direct' if args.direct else 'donetick-sso' if args.sso else 'donetick') as env:
        subprocess.run(['node', HERE/'web.cjs', *(['--direct'] if args.direct else ['--sso'] if args.sso else [])], env=env, check=True, timeout=420)

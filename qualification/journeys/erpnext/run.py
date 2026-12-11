#!/usr/bin/env python3
"""Run the Customer creation and refusal journey on a fresh ERPNext site."""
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
    mode.add_argument('--direct', action='store_true', help='require the generated issuer-free Desk image')
    mode.add_argument('--sso', action='store_true', help='require the generated subject-bound Desk image')
    args = p.parse_args()
    suite = 'erpnext-direct' if args.direct else 'erpnext-sso' if args.sso else 'erpnext'
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), suite) as env:
        subprocess.run(['node', HERE/'web.cjs'], env={**env,'ERP_SUITE':suite}, check=True, timeout=480)

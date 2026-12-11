#!/usr/bin/env python3
"""Exercise a synthetic household ledger through the private Firefly browser route."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'seafile'))
from vm import fixture

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument('--sso', action='store_true', help='require generated SSO with two ordinary members and an issuer-only user')
    modes.add_argument('--direct', action='store_true', help='require the issuer-free native finance image and member roster')
    p.add_argument('--importer', action='store_true', help='exercise manual CSV consent, mapping and ledger readback')
    p.add_argument('image', type=Path)
    p.add_argument('scratch', type=Path)
    args = p.parse_args()
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), 'firefly-direct' if args.direct else 'firefly-sso' if args.sso else 'firefly') as env:
        env['PW_FINANCE_CONTROLS'] = '1' if args.sso else '0'
        env['PW_FINANCE_MODE'] = 'direct' if args.direct else 'sso'
        driver = 'importer.cjs' if args.importer else 'web.cjs'
        subprocess.run(['node', HERE/driver], env=env, check=True, timeout=600 if args.importer else 420)

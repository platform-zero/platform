#!/usr/bin/env python3
"""Run the private Forgejo issue journey on one new site."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'seafile'))
from vm import fixture

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--sso', action='store_true', help='require the generated native OIDC stack and the private issuer roster')
    modes.add_argument('--direct', action='store_true', help='require generated native-only stack and its commissioning policy')
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    args = parser.parse_args()
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), 'forgejo-direct' if args.direct else 'forgejo-sso' if args.sso else 'forgejo') as env:
        env['PW_FORGEJO_MODE']='sso' if args.sso else 'direct' if args.direct else 'historical'
        subprocess.run(['node', HERE/'web.cjs'], env=env, check=True, timeout=560 if args.sso else 300)

#!/usr/bin/env python3
"""Run the notebook execution and persistence case on a newly commissioned Hub worker."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'seafile'))
from vm import fixture

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image', type=Path)
    p.add_argument('scratch', type=Path)
    modes=p.add_mutually_exclusive_group()
    modes.add_argument('--direct', action='store_true', help='use the generated issuer-free Hub parent')
    modes.add_argument('--sso', action='store_true', help='use the generated subject-bound Hub parent')
    args = p.parse_args()
    mode='sso' if args.sso else 'direct' if args.direct else 'historical'
    suite='jupyterhub' if mode=='historical' else 'jupyterhub-'+mode
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), suite) as env:
        env['PW_HUB_MODE']=mode
        subprocess.run(['node', HERE/'web.cjs'], env=env, check=True, timeout=600)

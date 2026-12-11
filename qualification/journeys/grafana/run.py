#!/usr/bin/env python3
"""Run the Grafana dashboard handoff on a fresh site."""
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
    modes=p.add_mutually_exclusive_group(); modes.add_argument('--direct',action='store_true'); modes.add_argument('--sso',action='store_true')
    args = p.parse_args(); mode='direct' if args.direct else 'sso' if args.sso else 'historical'
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), 'grafana' if mode=='historical' else 'grafana-'+mode) as env:
        env['PW_GRAFANA_MODE']=mode
        subprocess.run(['node', HERE/'web.cjs'], env=env, check=True, timeout=300)

#!/usr/bin/env python3
"""Run the notebook execution and persistence case on a newly commissioned Hub worker."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import auth_mode, run_web

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image', type=Path)
    p.add_argument('scratch', type=Path)
    modes=p.add_mutually_exclusive_group()
    modes.add_argument('--direct', action='store_true', help='use the generated issuer-free Hub parent')
    modes.add_argument('--sso', action='store_true', help='use the generated subject-bound Hub parent')
    args = p.parse_args()
    run_web(HERE,args,auth_mode(args),historical='jupyterhub',old_settings={'PW_HUB_MODE':'historical'})

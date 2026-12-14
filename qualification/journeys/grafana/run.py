#!/usr/bin/env python3
"""Run the Grafana dashboard handoff on a fresh site."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import auth_mode, run_web

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image', type=Path); p.add_argument('scratch', type=Path)
    modes=p.add_mutually_exclusive_group(); modes.add_argument('--direct',action='store_true'); modes.add_argument('--sso',action='store_true')
    args = p.parse_args()
    run_web(HERE,args,auth_mode(args),historical='grafana',old_settings={'PW_GRAFANA_MODE':'historical'})

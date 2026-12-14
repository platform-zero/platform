#!/usr/bin/env python3
"""Send and retrieve one original local message through SOGo on a new private site."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import auth_mode, run_web

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image', type=Path); p.add_argument('scratch', type=Path)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--direct', action='store_true'); mode.add_argument('--sso', action='store_true')
    args = p.parse_args()
    run_web(HERE,args,auth_mode(args),historical='localmail')

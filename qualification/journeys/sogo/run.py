#!/usr/bin/env python3
"""Run the SOGo draft journey on a new private site."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import run_web

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sso',action='store_true'); p.add_argument('image', type=Path); p.add_argument('scratch', type=Path)
    args = p.parse_args()
    run_web(HERE,args,'sso' if args.sso else 'direct')

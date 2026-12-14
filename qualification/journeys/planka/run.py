#!/usr/bin/env python3
"""Run a complete private board handoff on one new disposable site."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import run_web

if __name__ == '__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--sso',action='store_true');a.add_argument('--trace',action='store_true');a.add_argument('image',type=Path);a.add_argument('scratch',type=Path);v=a.parse_args()
    run_web(HERE,v,'sso' if v.sso else 'direct')

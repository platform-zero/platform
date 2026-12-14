#!/usr/bin/env python3
"""Run the private library, share and revocation in Chromium on one generated site."""
import argparse
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import run_web

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=['direct','sso'])
    p.add_argument('image',type=Path)
    p.add_argument('scratch',type=Path)
    v=p.parse_args()
    run_web(HERE,v,v.mode)

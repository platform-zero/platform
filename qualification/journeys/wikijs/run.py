#!/usr/bin/env python3
"""Exercise handbook publishing, discovery and revision history on a fresh Wiki.js site."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import run_web

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct',action='store_true')
    parser.add_argument('--v3',action='store_true',help='use the shipped Wiki.js 3 browser UI')
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    args = parser.parse_args()
    run_web(HERE,args,'direct' if args.direct else 'sso',legacy_wiki=not args.v3)

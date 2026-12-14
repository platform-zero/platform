#!/usr/bin/env python3
"""Exercise the document server from two Seafile sessions on a fresh site."""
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
    a = p.parse_args()
    run_web(HERE,a,auth_mode(a),historical='onlyoffice',old_settings={'PW_FILES_MODE':'historical'})

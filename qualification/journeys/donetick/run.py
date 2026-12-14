#!/usr/bin/env python3
"""Run the DoneTick browser journey on one newly commissioned CHORE1 site."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import auth_mode, run_web

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--sso', action='store_true', help='require the generated subject-bound app entry')
    mode.add_argument('--direct', action='store_true', help='require a generated issuer-free native roster')
    args = parser.parse_args()
    run_web(HERE,args,auth_mode(args),historical='donetick')

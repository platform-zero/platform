#!/usr/bin/env python3
"""Run the private Forgejo issue journey on one new site."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import auth_mode, run_web

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--sso', action='store_true', help='require the generated native OIDC stack and the private issuer roster')
    modes.add_argument('--direct', action='store_true', help='require generated native-only stack and its commissioning policy')
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    args = parser.parse_args()
    run_web(HERE,args,auth_mode(args),historical='forgejo',old_settings={'PW_FORGEJO_MODE':'historical'})

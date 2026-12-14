#!/usr/bin/env python3
"""Run the ordinary Mastodon private mention handoff on one fresh Debian site."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import auth_mode, run_web

if __name__ == '__main__':
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument('image',type=Path); a.add_argument('scratch',type=Path)
    modes=a.add_mutually_exclusive_group()
    modes.add_argument('--direct',action='store_true'); modes.add_argument('--sso',action='store_true'); v=a.parse_args()
    run_web(HERE,v,auth_mode(v),historical='mastodon',old_settings={'PW_SOCIAL_MODE':'historical'})

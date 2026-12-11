#!/usr/bin/env python3
"""Run the ordinary Mastodon private mention handoff on one fresh Debian site."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'seafile'))
from vm import fixture

if __name__ == '__main__':
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument('image',type=Path); a.add_argument('scratch',type=Path)
    modes=a.add_mutually_exclusive_group()
    modes.add_argument('--direct',action='store_true'); modes.add_argument('--sso',action='store_true'); v=a.parse_args()
    suite='mastodon-sso' if v.sso else 'mastodon-direct' if v.direct else 'mastodon'
    with fixture(v.image.resolve(strict=True),v.scratch.resolve(strict=True),suite) as env:
        env['PW_SOCIAL_MODE']='sso' if v.sso else 'direct' if v.direct else 'historical'
        subprocess.run(['node',HERE/'web.cjs'],env=env,check=True,timeout=300)

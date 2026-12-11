#!/usr/bin/env python3
"""Run a complete private board handoff on one new disposable site."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'seafile'))
from vm import fixture

if __name__ == '__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--sso',action='store_true');a.add_argument('--trace',action='store_true');a.add_argument('image',type=Path);a.add_argument('scratch',type=Path);v=a.parse_args()
    with fixture(v.image.resolve(strict=True),v.scratch.resolve(strict=True),'planka-sso' if v.sso else 'planka',board_trace=v.trace) as env:
        env['PW_BOARD_MODE']='sso' if v.sso else 'direct'
        subprocess.run(['node',HERE/'web.cjs'],env=env,check=True,timeout=420 if v.sso else 240)

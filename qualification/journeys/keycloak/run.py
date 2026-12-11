#!/usr/bin/env python3
"""Exercise the real account console, private verification mail, and a protected app on one fresh VM."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'seafile'))
from vm import fixture

if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__); a.add_argument('image',type=Path); a.add_argument('scratch',type=Path)
    a.add_argument('--generated',action='store_true',help='also read a real consumer query and verify an independent denial')
    args=a.parse_args()
    with fixture(args.image.resolve(strict=True),args.scratch.resolve(strict=True),'prometheus') as env:
        env['PW_ISSUER_GENERATED']='1' if args.generated else '0'
        subprocess.run(['node',HERE/'web.cjs'],env=env,check=True,timeout=340)

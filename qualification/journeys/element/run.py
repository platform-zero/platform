#!/usr/bin/env python3
"""Run Element Web first, then (with --apk) the Element X handoff on a separate fresh VM site."""
import argparse
from pathlib import Path
import subprocess as sp
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'seafile'))
from vm import fixture

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('scratch',type=Path)
    p.add_argument('--apk',type=Path,help='signed upstream Element X x86_64 APK for the second leg')
    args=p.parse_args();image=args.image.resolve(strict=True);scratch=args.scratch.resolve(strict=True)
    if args.apk:
        from android import preflight, run
        apk=args.apk.resolve(strict=True);preflight(apk)
    with fixture(image,scratch,'element') as env:
        sp.run(['node',HERE/'web.cjs'],env=env,timeout=600,check=True)
    if args.apk:
        with fixture(image,scratch,'element') as env:run(env,scratch,apk)

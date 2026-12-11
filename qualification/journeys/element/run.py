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
    mode=p.add_mutually_exclusive_group()
    mode.add_argument('--direct', action='store_true',help='issuer-free native MAS members')
    mode.add_argument('--sso',action='store_true',help='require generated Element SSO plan and warm-issuer return')
    p.add_argument('--apk',type=Path,help='signed upstream Element X x86_64 APK for the second leg')
    p.add_argument('--phone-only',action='store_true',help='run just the pinned APK on a new site; no browser-leg credit')
    args=p.parse_args()
    if args.phone_only and not args.apk:p.error('--phone-only requires --apk')
    image=args.image.resolve(strict=True);scratch=args.scratch.resolve(strict=True)
    if args.apk:
        from android import preflight, run
        apk=args.apk.resolve(strict=True);preflight(apk)
    suite='element-direct' if args.direct else 'element-sso' if args.sso else 'element'
    if not args.phone_only:
        with fixture(image,scratch,suite) as env:
            sp.run(['node',HERE/'web.cjs',*(['--direct'] if args.direct else ['--sso'] if args.sso else [])],env=env,timeout=600,check=True)
    if args.apk:
        with fixture(image,scratch,suite) as env:run(env,scratch,apk,direct=args.direct,verify_device=args.sso or args.direct)

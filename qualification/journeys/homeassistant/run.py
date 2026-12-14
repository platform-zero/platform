#!/usr/bin/env python3
"""Run one browser journey on a fresh commissioned Home Assistant VM."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from disposable_vm import fixture
from scoped import auth_mode, suite_for, web


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    parser.add_argument('--apk', type=Path, help='run the stock Companion on a separate fresh site')
    parser.add_argument('--phone-only', action='store_true', help='run only the Companion handoff; requires --apk')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--direct',action='store_true',help='generated native-only HA ingress; no gateway or issuer')
    modes.add_argument('--sso',action='store_true',help='generated application OIDC and optional Companion device sign-in')
    args = parser.parse_args()
    if args.phone_only and not args.apk:
        parser.error('--phone-only requires --apk')
    mode=auth_mode(args)
    suite=suite_for(HERE,mode,'homeassistant')
    image=args.image.resolve(strict=True); scratch=args.scratch.resolve(strict=True)
    if args.apk:
        from android import check_apk, paired
        apk=args.apk.resolve(strict=True)
        check_apk(apk)
    if not args.phone_only:
        with fixture(image, scratch, suite) as env:
            env['PW_HA_MODE']=mode
            web(HERE, env, mode)
    if args.apk:
        with fixture(image, scratch, suite) as env:
            env['PW_HA_MODE']=mode
            paired(env, scratch, apk)


if __name__ == '__main__':
    main()

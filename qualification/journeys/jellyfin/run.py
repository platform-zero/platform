#!/usr/bin/env python3
"""Run Jellyfin playback against a new, private library."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'seafile'))
from vm import fixture

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image', type=Path); p.add_argument('scratch', type=Path)
    auth = p.add_mutually_exclusive_group()
    auth.add_argument('--direct', action='store_true', help='verify the generated issuer-free media stack')
    auth.add_argument('--sso', action='store_true', help='verify the generated OIDC Quick Connect media stack')
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--apk', type=Path, help='also exercise stock Android on a second fresh site after Web passes')
    mode.add_argument('--inspect-catalog', action='store_true',
                   help='inspect identities, library policies and each user’s own catalog only; not a journey pass')
    p.add_argument('--phone-only', action='store_true', help='run only the pinned APK on a fresh site; no Web-leg credit')
    args = p.parse_args()
    if args.phone_only and not args.apk:
        p.error('--phone-only requires --apk')
    if args.apk:
        from android import check_apk, paired
        apk = args.apk.resolve(strict=True)
        check_apk(apk)
    image, scratch = args.image.resolve(strict=True), args.scratch.resolve(strict=True)
    if args.sso and args.inspect_catalog:
        p.error('catalog inspection uses native sign-in; use the SSO Web journey instead')
    mode = 'sso' if args.sso else 'direct' if args.direct else 'historical'
    suite = 'jellyfin' if mode == 'historical' else 'jellyfin-' + mode
    if not args.phone_only:
        with fixture(image, scratch, suite) as env:
            env['PW_JELLYFIN_MODE'] = mode
            script = 'sso.cjs' if args.sso else 'inspect-catalog.cjs' if args.inspect_catalog else 'web.cjs'
            subprocess.run(['node', HERE/script], env=env, check=True, timeout=530 if args.sso else 320)
    if args.apk:
        with fixture(image, scratch, suite) as env:
            env['PW_JELLYFIN_MODE'] = mode
            paired(env, scratch, apk)

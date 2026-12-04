#!/usr/bin/env python3
"""Run Chromium first, then stock Android and a fresh Chromium history readback on the same new site."""
import argparse
from pathlib import Path
import subprocess as sp
from android import HERE, preflight, run
from vm import fixture

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('scratch',type=Path)
    p.add_argument('--apk',type=Path,help='also run stock ntfy Android after Playwright');a=p.parse_args()
    if a.apk: preflight(a.apk.resolve(strict=True))
    with fixture(a.image.resolve(strict=True),a.scratch.resolve(strict=True),'ntfy') as env:
        sp.run(['node',HERE/'browser.cjs'],env=env,check=True,timeout=480)
        if a.apk: run(env,a.scratch,a.apk.resolve(strict=True))

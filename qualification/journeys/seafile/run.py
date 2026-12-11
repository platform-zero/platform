#!/usr/bin/env python3
"""Run the private library, share and revocation in Chromium on one generated site."""
import argparse
from pathlib import Path
import subprocess
from vm import fixture, HERE

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=['direct','sso'])
    p.add_argument('image',type=Path)
    p.add_argument('scratch',type=Path)
    v=p.parse_args()
    with fixture(v.image.resolve(strict=True),v.scratch.resolve(strict=True),'seafile-'+v.mode) as env:
        subprocess.run(['node',HERE/'journey.cjs'],env=env,check=True,timeout=300)

#!/usr/bin/env python3
"""Exercise the document server from two Seafile sessions on a fresh site."""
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
    modes=p.add_mutually_exclusive_group(); modes.add_argument('--direct',action='store_true'); modes.add_argument('--sso',action='store_true')
    a = p.parse_args()
    mode='direct' if a.direct else 'sso' if a.sso else 'historical'
    with fixture(a.image.resolve(strict=True), a.scratch.resolve(strict=True), 'onlyoffice' if mode=='historical' else 'onlyoffice-'+mode) as env:
        env['PW_FILES_MODE']=mode
        subprocess.run(['node', HERE/'web.cjs'], env=env, check=True, timeout=360)

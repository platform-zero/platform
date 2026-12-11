#!/usr/bin/env python3
"""Show (but never accept) the disposable Planka board's first-login notice."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'seafile'))
from vm import fixture

if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('image',type=Path);a.add_argument('scratch',type=Path);v=a.parse_args()
    with fixture(v.image.resolve(strict=True),v.scratch.resolve(strict=True),'planka') as env:
        subprocess.run(['node',HERE/'notice.cjs'],env=env,check=True,timeout=80)

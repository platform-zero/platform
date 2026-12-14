#!/usr/bin/env python3
"""Exercise the real account console, private verification mail, and a protected app on one fresh VM."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'journey_core'))
from scoped import run_web

if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__); a.add_argument('image',type=Path); a.add_argument('scratch',type=Path)
    mode=a.add_mutually_exclusive_group()
    mode.add_argument('--generated',action='store_true',help='also read a real consumer query and verify an independent denial')
    mode.add_argument('--idle',action='store_true',help='separate disposable login after natural session expiry (about 18 minutes idle)')
    args=a.parse_args()
    if args.idle:
        from disposable_vm import fixture
        from journey_registry import binding
        import subprocess
        spec=binding((HERE.name,'idle'),integrated=False)
        with fixture(args.image.resolve(strict=True),args.scratch.resolve(strict=True),spec.suite) as env:
            subprocess.run(['node',HERE/spec.script],env=env,check=True,timeout=spec.seconds)
    else:
        run_web(HERE,args,'sso' if args.generated else 'historical',historical='prometheus',old_settings={'PW_ISSUER_GENERATED':'0'})

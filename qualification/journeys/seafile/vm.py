#!/usr/bin/env python3
"""Legacy Files CLI and import path for the shared disposable VM adapter."""
import argparse
from pathlib import Path
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'journey_core'))
import disposable_vm

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    args = parser.parse_args()
    with disposable_vm.fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True)) as env:
        subprocess.run(['node',Path(__file__).resolve().with_name('journey.cjs')],env=env,check=True,timeout=600)
else:
    # One module (including the VM slot and shutdown hooks), not two copies.
    sys.modules[__name__] = disposable_vm

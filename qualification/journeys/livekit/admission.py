#!/usr/bin/env python3
"""Measure call admission on a fresh LiveKit site; not a media journey or release gate."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'seafile'))
from vm import fixture

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    args = parser.parse_args()
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), 'element') as env:
        result = subprocess.run(['node', HERE / 'web-admission.cjs'], env=env, timeout=420)
    sys.exit(result.returncode if result.returncode >= 0 else 1)

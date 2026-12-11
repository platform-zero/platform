#!/usr/bin/env python3
"""Run the private offline search journey on a new SearXNG VM."""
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
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), 'searxng') as env:
        subprocess.run(['node', HERE/'web.cjs'], env=env, check=True, timeout=300)

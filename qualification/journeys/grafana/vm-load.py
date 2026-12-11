#!/usr/bin/env python3
"""Read real VM + dynamic container metrics through the provisioned Grafana dashboard."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'seafile'))
from vm import fixture

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image', type=Path); p.add_argument('scratch', type=Path)
    args = p.parse_args()
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), 'grafana', metrics_workload=True) as env:
        subprocess.run(['node', HERE/'vm-load.cjs'], env=env, check=True, timeout=300)

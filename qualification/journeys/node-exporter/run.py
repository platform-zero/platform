#!/usr/bin/env python3
"""Run the node-exporter operator journey through Prometheus on one fresh site."""
import argparse
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'seafile'))
from vm import fixture

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path)
    parser.add_argument('--generated', action='store_true')
    parser.add_argument('--expected-version')
    parser.add_argument('--expected-revision')
    args = parser.parse_args()
    expected = []
    if args.expected_version is not None or args.expected_revision is not None:
        if not args.generated or not re.fullmatch(r'\d+\.\d+\.\d+', args.expected_version or '') or not re.fullmatch(r'[0-9a-f]{40}', args.expected_revision or ''):
            parser.error('an expected build requires --generated and both the release version and 40-character revision')
        expected = [args.expected_version, args.expected_revision]
    with fixture(args.image.resolve(strict=True), args.scratch.resolve(strict=True), 'node-exporter-sso' if args.generated else 'prometheus') as env:
        subprocess.run(['node', HERE / 'web.cjs', *expected], env=env, check=True, timeout=300)

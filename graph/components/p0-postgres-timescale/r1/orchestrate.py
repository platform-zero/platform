#!/usr/bin/env python3
"""Compare previously recorded worker outputs offline."""
import argparse
import json
from pathlib import Path

from compare import compare, load


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)
    results = sub.add_parser('compare')
    results.add_argument('worker_a_output', type=Path)
    results.add_argument('worker_b_output', type=Path)
    a = p.parse_args()
    report = compare(load(a.worker_a_output, 'worker-a'), load(a.worker_b_output, 'worker-b'))
    print(json.dumps(report, indent=2))
    if not report['matchingImage']:
        raise SystemExit(1)


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from None
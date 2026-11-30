#!/usr/bin/env python3
"""Historical Matrix launcher, restricted to the MAS browser workflow."""
import argparse
import hashlib
import json
from pathlib import Path
if not __debug__:
    raise SystemExit('Optimized Python is not admitted')
helper = Path(__file__).with_name('matrix_qualified.py')
if helper.is_symlink() or hashlib.sha256(helper.read_bytes()).hexdigest() != '4f30d48e674d89c5323c283d63e389970d0feca03a1c3a661299bda06bbfead0':
    raise SystemExit('Matrix adapter dependency changed')
from matrix_qualified import execute, private_file


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        request = json.loads(private_file(args.request).read_text())
        invocation = request['invocation']
        case = tuple(invocation[k] for k in ('serviceId', 'journey', 'surface', 'variant'))
        if case != ('matrix-authentication-service', 'workflow', 'WEB', 'BROWSER'):
            raise ValueError('Not the MAS browser case')
        execute(request, Path(args.result))
    except Exception as error:
        raise SystemExit('Matrix adapter failed: ' + type(error).__name__) from None


if __name__ == '__main__':
    main()

#!/usr/bin/python3
"""LiveKit WEB gate. The pinned native SDK fixture is not the selected human UI."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
from pathlib import Path

LIVEKIT_NATIVE_SHA = 'fe59dc3551920009079d598f3f6e36a46e8a2d6dce61e9f9228732b210edd49b'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    parser.parse_args()
    # Keep the reviewed dependency pin; changes require re-audit, never delegation.
    path = Path(__file__).with_name('livekit-native.py')
    if hashlib.sha256(path.read_bytes()).hexdigest() != LIVEKIT_NATIVE_SHA:
        raise SystemExit('Original native LiveKit authorization source changed')
    raise SystemExit('LiveKit WEB blocked: the SDK media fixture does not observe '
                     'a signed-in Element call or a nonmember refusal')


if __name__ == '__main__':
    main()

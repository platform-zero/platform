#!/usr/bin/python3
"""Original MatrixRTC Element + LiveKit SDK real browser E2EE/forced-relay source."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

LIVEKIT_NATIVE_SHA = 'fe59dc3551920009079d598f3f6e36a46e8a2d6dce61e9f9228732b210edd49b'


def main():
    path = Path(__file__).with_name('livekit-native.py')
    if hashlib.sha256(path.read_bytes()).hexdigest() != LIVEKIT_NATIVE_SHA:
        raise SystemExit('Original native LiveKit authorization source changed')
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location('livekit_native_qualified', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        matrix = module.matrix_helper()
        request = json.loads(matrix.private_file(args.request).read_text())
        matrix.save(args.result, module.execute(request, forced_variant='BROWSER'))
    except Exception:
        raise SystemExit('Original LiveKit browser media/relay uncertain; retain source') from None


if __name__ == '__main__':
    main()

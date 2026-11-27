#!/usr/bin/python3
"""Official Element X encrypted call plus independent native selected TURN relay on API34/API36."""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HELPER_SHA256 = '1e5667fe6abdac89c973b136e139c66374c20f698dd1551b45c644fa0bf5a09a'
TARGET = 'livekit'


def main():
    helper = Path(__file__).with_name('matrix_android_qualified.py')
    if hashlib.sha256(helper.read_bytes()).hexdigest() != HELPER_SHA256:
        raise SystemExit('Official Matrix Android helper changed; no client execution')
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location('matrix_android_qualified', helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        request = json.loads(module.private(args.request))
        module.need(request['invocation']['serviceId'] == TARGET, 'Foreign LiveKit Android case')
        module.save(args.result, module.execute(request))
    except Exception:
        raise SystemExit('Original LiveKit Android TURN observation uncertain; preserve source') from None


if __name__ == '__main__':
    main()

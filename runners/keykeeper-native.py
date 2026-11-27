#!/usr/bin/env python3
"""Candidate-pinned entrypoint for native Bao CLI and browser workflows."""
import sys

if __name__ == '__main__':
    try:
        if not __debug__:
            raise RuntimeError('Optimized Python prohibited')
        sys.dont_write_bytecode = True
        from keykeeper_bao import main
        main()
    except (Exception, KeyboardInterrupt):
        sys.exit('Native Bao adapter refused; no retry is authorized.')

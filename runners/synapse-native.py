#!/usr/bin/env python3
"""Native Synapse wire-event/media assertions plus actual client recovery, not a health check."""
import hashlib
from pathlib import Path
if not __debug__:
    raise SystemExit('Optimized Python is not admitted')
helper = Path(__file__).with_name('matrix_qualified.py')
if helper.is_symlink() or hashlib.sha256(helper.read_bytes()).hexdigest() != '6150b7da4b21088d9881a1e158f27c4c51c6e5c6087df5aa47a1264dddd78aa7':
    raise SystemExit('Matrix adapter dependency changed')
from matrix_qualified import main
if __name__ == '__main__':
    main()

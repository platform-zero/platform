#!/usr/bin/env python3
"""Native Synapse wire-event/media assertions plus actual client recovery, not a health check."""
import hashlib
from pathlib import Path
if not __debug__:
    raise SystemExit('Optimized Python is not admitted')
helper = Path(__file__).with_name('matrix_qualified.py')
if helper.is_symlink() or hashlib.sha256(helper.read_bytes()).hexdigest() != '4f30d48e674d89c5323c283d63e389970d0feca03a1c3a661299bda06bbfead0':
    raise SystemExit('Matrix adapter dependency changed')
from matrix_qualified import main
if __name__ == '__main__':
    main()

#!/usr/bin/env python3
if not __debug__:
    raise SystemExit("Optimized Python is prohibited")
import hashlib
from pathlib import Path
import runpy
import sys

try:
    helper = Path(__file__).resolve().with_name("d05_identity_common.py")
    if helper.is_symlink() or hashlib.sha256(helper.read_bytes()).hexdigest() != "d82ec30bf360cd65f37950c5210c026e0842f7c31bfb4f670076c5560c471e18":
        raise RuntimeError("Adapter source closure changed")
    runpy.run_path(str(helper))["main"]("human-agent-authorization")
except (Exception, KeyboardInterrupt):
    print("Native identity journey failed; retain intent and do not replay uncertain effects", file=sys.stderr)
    sys.exit(1)

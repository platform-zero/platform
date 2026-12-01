#!/usr/bin/env python3
if not __debug__:
    raise SystemExit("Optimized Python is prohibited")
import hashlib
from pathlib import Path
import sys

try:
    sys.dont_write_bytecode = True
    directory = Path(__file__).resolve().parent
    # Do not dispatch to the retired /api/items workflow or use unpinned helpers.
    for name, digest in {
        "human_agent_bao.py": "5f820a1299f05ca2d8930218dca56729cdf44cc5d3b792f62d7e30c95ea60748",
        "keykeeper_bao.py": "afb9d5e375fec5247c5958a203d98044d2807c23194b21d1cdd122cf5d0b733b",
        "portable_site.py": "cd908edad105a370f80d52bf7dfffca66bbf2118d15ab1a31fbbe24a4e3070eb",
        "d05_identity_common.py": "33096939ef7c2bccae5332d7641a48dc0c7149158ef3a0d6186da084ccc0fc76",
    }.items():
        helper = directory / name
        if helper.is_symlink() or hashlib.sha256(helper.read_bytes()).hexdigest() != digest:
            raise RuntimeError("Adapter source closure changed")
    from human_agent_bao import main
    main()
except (Exception, KeyboardInterrupt):
    print("Native authorization fixture refused or uncertain; retain intent, do not replay writes.", file=sys.stderr)
    sys.exit(1)

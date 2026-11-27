#!/usr/bin/env python3
"""Real onboarding-site entry followed by the original Keycloak browser MFA journey."""
if not __debug__:
    raise SystemExit('Optimized Python is prohibited before imports/effects')
import hashlib
from pathlib import Path
import runpy
import sys

IDENTITY_BROWSER_SHA256 = 'eb2054ee6ab024e602f514bf020b2ab7f782c206e6bfaafb1cc3c1e5157db367'
try:
    helper = Path(__file__).resolve().with_name('keycloak-browser.py')
    if helper.is_symlink() or hashlib.sha256(helper.read_bytes()).hexdigest() != IDENTITY_BROWSER_SHA256:
        raise RuntimeError('Browser identity helper bytes changed')
    runpy.run_path(str(helper))['main']('identity-onboarding')
except (Exception, KeyboardInterrupt):
    print('Onboarding browser journey failed; retain original source identity', file=sys.stderr)
    raise SystemExit(1) from None

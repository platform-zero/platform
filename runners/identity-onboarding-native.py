#!/usr/bin/env python3
"""Exact Keycloak native onboarding contract; uses the same journalled identity implementation."""
if not __debug__:
    raise SystemExit('Optimized Python is prohibited before imports/effects')
import hashlib
from pathlib import Path
import runpy
import sys

# Replace only when the exact Keycloak native source and its regression source are reviewed.
IDENTITY_NATIVE_SHA256 = 'eb6b77728af7c3421116605ff899f4f098a1efc5f2741259204d6cb9f9287c9e'

try:
    helper = Path(__file__).resolve().with_name('keycloak-native.py')
    if helper.is_symlink() or hashlib.sha256(helper.read_bytes()).hexdigest() != IDENTITY_NATIVE_SHA256:
        raise RuntimeError('Native identity helper bytes changed')
    runpy.run_path(str(helper))['main']('identity-onboarding')
except (Exception, KeyboardInterrupt):
    print('Onboarding native journey failed; retain uncertain intent', file=sys.stderr)
    raise SystemExit(1) from None

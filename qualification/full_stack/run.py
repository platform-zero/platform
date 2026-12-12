#!/usr/bin/env python3
"""Run the complete SSO case inventory twice, on serial disposable sites."""
import argparse
from functools import partial
import os
from pathlib import Path
import re
import stat

from actions import action, check_stock_inputs, suites
from pair import run_pair, sha256
from shared_vm import fresh, verify_private_lan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('scratch', type=Path, help='existing private operator-owned scratch directory')
    parser.add_argument('apk_dir', type=Path, nargs='?', help='required for journey qualification')
    parser.add_argument('--boot-only', action='store_true', help='supervise one fresh boot and ACPI shutdown, without journeys or a qualification receipt')
    parser.add_argument('--legacy-boot', action='store_true', help='use the draft-only commissioning record (boot diagnostics on the predecessor image only)')
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--rtc', action='store_true', help='use the private-lan namespace and tap')
    args = parser.parse_args()
    os.umask(0o077)
    if not re.fullmatch('[a-f0-9]{64}',args.sha256): parser.error('expected an image SHA-256')
    scratch = args.scratch.resolve(strict=True)
    meta = scratch.stat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        parser.error('scratch must be a private directory owned by this operator')
    if os.geteuid() == 0: parser.error('do not run clients as root')
    if args.legacy_boot and not args.boot_only: parser.error('--legacy-boot requires --boot-only')
    if args.rtc: verify_private_lan()
    if args.boot_only:
        image=args.image.resolve(strict=True)
        print('Boot supervision only; verifying pinned image before launch.', flush=True)
        if sha256(image)!=args.sha256: parser.error('image does not match the required SHA-256')
        with fresh(image,1,scratch,{},rtc=args.rtc,legacy_boot=args.legacy_boot):
            print('Guest ready; no journeys scheduled.', flush=True)
        return True
    if args.apk_dir is None: parser.error('apk_dir is required unless --boot-only is specified')
    apk_dir=args.apk_dir.resolve(strict=True)
    check_stock_inputs(apk_dir)
    boot = partial(fresh,scratch=scratch,suites=suites(),rtc=args.rtc)
    dispatch = partial(action,scratch=scratch,apk_dir=apk_dir)
    return run_pair(args.image,scratch/'evidence',boot,dispatch,expected_sha256=args.sha256)


if __name__ == '__main__':
    raise SystemExit(0 if main() else 1)

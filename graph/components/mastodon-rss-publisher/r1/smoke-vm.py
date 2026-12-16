#!/usr/bin/env python3
"""Probe the embedded RSS, PostgreSQL and Kopia images on a new, uncommissioned disk."""
import argparse
import base64
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(REPO / 'image'))
import ovmf_test
from ovmf_test import call, digest


def run(root, archive, work):
    os.umask(0o077)
    work.mkdir()
    disk = work / 'site.raw'
    with disk.open('xb') as f:
        f.truncate(8 * 1024**3)
    call(['mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E',
          'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0', disk])
    observer = work / 'observer.sh'
    kopia = HERE.parents[1] / 'kopia/r1'
    pin = digest(archive)
    witness = '''#!/bin/bash
set -Eeuo pipefail
umask 077
trap 'printf "Canonical observer failed at line %s\\n" "$LINENO" >&2' ERR
install -d -m 0700 /run/p0-proof
'''
    for source, target in ((kopia / 'smoke.sh', 'kopia-smoke.sh'), (HERE / 'smoke.py', 'rss-smoke.py')):
        encoded = base64.b64encode(source.read_bytes()).decode()
        witness += f"printf '%s' '{encoded}' | base64 -d > /run/p0-proof/{target}\n"
    witness += f"[[ $(sha256sum < /usr/share/p0/images/mastodon-rss-publisher.oci) == '{pin}  -' ]]\n"
    observer.write_text(witness + (HERE / 'smoke-guest.sh').read_text())
    print(f'canonical root SHA-256: {digest(root)}; RSS archive SHA-256: {pin}', flush=True)
    ovmf_test.boot(work, root, disk, 'native', 'P0-KOPIA-RSS PASS', phase='native',
                   observer=observer, independent=True, hold_prepare=True, memory_mib=4096,
                   observer_seconds=540, boot_seconds=600, shutdown_seconds=90)
    call(['e2fsck', '-fn', disk])


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('canonical_root', 'rss_archive', 'new_work_dir'):
        p.add_argument(name, type=Path)
    args = p.parse_args()
    run(args.canonical_root.resolve(strict=True), args.rss_archive.resolve(strict=True), args.new_work_dir.resolve())

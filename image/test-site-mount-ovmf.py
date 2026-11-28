#!/usr/bin/env python3
"""Prove firmware boot and fresh writable P0SITE mount, independently of service readiness."""
import argparse
import os
from pathlib import Path
from ovmf_test import boot, call, digest, need

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('image', type=Path)
p.add_argument('run', type=Path)
a = p.parse_args()
os.umask(0o077)
root, run = a.image.resolve(strict=True), a.run.resolve()
run.mkdir(mode=0o700)
disk = run / 'site.raw'
with disk.open('xb') as f:
    f.truncate(64 * 1024**3)
call(['mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E', 'root_owner=0:0,root_perms=0700', disk])
uuid = call(['blkid', '-p', '-s', 'UUID', '-o', 'value', disk], capture=True).strip()
original = digest(root)
line = boot(run, root, disk, 'fresh', 'P0-MOUNT uuid=', 'mount', observer=Path(__file__).parent/'tests/site-mount-probe.sh', memory_mib=16384, boot_seconds=1800, observe_mount=True)
need(line.endswith('P0-MOUNT uuid=' + uuid), 'wrong guest site disk')
call(['e2fsck', '-fn', disk])
need(digest(root) == original, 'root changed')
print(f'PASS: UEFI boot and clean writable P0SITE mount; uuid={uuid} root={original}. Not a service readiness test.')

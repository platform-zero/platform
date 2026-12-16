#!/usr/bin/env python3
"""Witness PostgreSQL/Forgejo readiness, verified database login and site TLS identity on three boots."""
import argparse
import os
from pathlib import Path
from ovmf_test import boot, call, digest, need

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('image', type=Path)
p.add_argument('run', type=Path)
a = p.parse_args(); os.umask(0o077)
root, run = a.image.resolve(strict=True), a.run.resolve(); run.mkdir(mode=0o700)
disk = run/'site.raw'
with disk.open('xb') as f:
    f.truncate(4 * 1024**3)
call(['mke2fs', '-q', '-F', '-t', 'ext4', '-L', 'P0SITE', '-E', 'root_owner=0:0,root_perms=0700', disk])
original = digest(root); marker = 'P0-PKI postgres-public-identity='
observer = Path(__file__).parent/'tests/site-pki-probe.sh'
def observe(site, phase):
    return boot(run, root, site, phase, marker, phase, observer=observer,
                memory_mib=4096, boot_seconds=270).split(marker)[-1]

identity = observe(disk, 'fresh')
need(len(identity) == 64 and observe(disk, 'reboot') == identity, 'changed site TLS identity')
call(['e2fsck', '-fn', disk]); source = digest(disk)
key, archive, restored = run/'test-age-key', run/'site.age', run/'restored.raw'
call(['age-keygen', '-o', key], capture=True)
recipient = call(['age-keygen', '-y', key], capture=True).strip()
tool = Path(__file__).parent/'cold-site.py'
pin = ['--expected-source-sha256', source]
call([tool, 'backup', disk, recipient, archive, *pin], timeout=300)
call([tool, 'restore', archive, key, restored, *pin], timeout=300)
need(not disk.samefile(restored) and digest(restored) == source, 'not an independent byte-exact restore')
need(observe(restored, 'restored') == identity, 'restored site identity changed')
call(['e2fsck', '-fn', restored]); need(digest(root) == original and digest(disk) == source, 'changed root or original site')
print(f'PASS: offline UEFI site PKI creation, reboot and independent encrypted cold restore; native Forgejo and verify-full PostgreSQL login; root={original}.')

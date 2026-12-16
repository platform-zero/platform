#!/usr/bin/python3 -IB
"""NIC-free, synthetic Recorder admission test. Never accepts an installation disk."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess as sp
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from ovmf_test import boot, need


STEPS = {'images', 'provision', 'negative-schema', 'database', 'negative-config', 'negative-owner',
         'negative-subject', 'launch', 'resolver', 'frontend', 'register', 'readback', 'signal-ready',
         'stop-core', 'stop-database'}


def project(line):
    match = re.search(r'\bRECORDER (?:RESULT (?:OK (?:install|return)|FAIL [0-9]{1,4})|STEP ([a-z-]{1,30}))$', line)
    return match[0] if match and (match[1] is None or match[1] in STEPS) else None


def admit(out):
    need(os.geteuid() != 0 and os.access('/dev/kvm', os.W_OK) and
         sp.run(['pgrep', '-x', 'qemu-system-x86'], stdout=sp.DEVNULL).returncode == 1, 'exclusive KVM required')
    need(shutil.disk_usage(out.parent).free >= 188 << 30 and
         int(next(row.split()[1] for row in Path('/proc/meminfo').read_text().splitlines()
                  if row.startswith('MemAvailable:'))) >= 40 << 20, 'insufficient component headroom')


def run(image, pin, profile, out):
    os.umask(0o077)
    need(image.resolve(strict=True) == image and out.resolve() == out and out.is_relative_to('/mnt/stack') and
         len(out.parts) > 3 and all(not set(str(p)) & set(',\n\r') for p in (image, out)), 'canonical paths required')
    directory = out.parent.stat()
    need(directory.st_uid == os.geteuid() and stat.S_IMODE(directory.st_mode) == 0o700, 'private parent required')
    admit(out)
    with image.open('rb') as root:
        meta = os.fstat(root.fileno())
        need(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid() and meta.st_nlink == 1 and
             stat.S_IMODE(meta.st_mode) == 0o400, 'expected owned immutable root')
        fcntl.fcntl(root, fcntl.F_SETLEASE, fcntl.F_RDLCK)
        need(hashlib.file_digest(root, 'sha256').hexdigest() == pin, 'incorrect root digest')
        out.mkdir(mode=0o700)
        disk = out/'site.raw'
        with disk.open('xb') as f:
            f.truncate(8 << 30)
            original = os.fstat(f.fileno())
        sp.run(['/usr/sbin/mke2fs', '-q', '-t', 'ext4', '-L', 'P0SITE', '-m', '0', '-E',
                'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0', disk], check=True)
        for phase in ('install', 'return'):
            admit(out)
            need(os.path.samestat(original, disk.lstat()) and disk.stat().st_nlink == 1 and
                 disk.stat().st_size == 8 << 30, 'wrong synthetic disk')
            # Reopen the leased, read-only descriptor. Do not follow a replaced image path.
            result = boot(out, Path(f'/proc/{os.getpid()}/fd/{root.fileno()}'), disk, phase, 'RECORDER RESULT ', phase,
                          observer=HERE/'recorder-guest.sh', observer_args=(profile,), independent=True,
                          hold_prepare=True, memory_mib=8192, cpus=4, observer_seconds=540,
                          boot_seconds=600, shutdown_seconds=120, serial_project=project)
            need(result == 'RECORDER RESULT OK '+phase, 'component test refused')
            sp.run(['/usr/sbin/e2fsck', '-fn', disk], check=True, timeout=90)
            need(os.path.samestat(meta, image.lstat()) and os.fstat(root.fileno()).st_ctime_ns == meta.st_ctime_ns
                 and fcntl.fcntl(root, fcntl.F_GETLEASE) == fcntl.F_RDLCK, 'changed root')
        print('PASS Recorder synthetic', profile, pin, flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('image', type=Path)
    cli.add_argument('pin')
    cli.add_argument('profile', choices=['native', 'oidc'])
    cli.add_argument('out', type=Path)
    run(**vars(cli.parse_args()))

#!/usr/bin/python3 -IB
"""Isolated Valkey or Office ledger fault. Always creates its own empty disposable disk."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess as sp
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from generation import bounded_bytes, disk_identity, private, require, standalone
from guest_trial import boot
from elastic_memory import full_policy, verify_telemetry
from rehearse import preflight


def receipt(component):
    if component == 'aof':
        rows = [b'record-%d\n' % i for i in range(1, 65)]
    elif component == 'office':
        rows = []
        for i in range(1, 65):
            key = hashlib.sha256(f'operation-{i}'.encode()).hexdigest()
            state = 'done' if i % 2 else 'pending'
            rows.append(f'office-callback-v2:{key}|{1800000000+i}|{state}\n'.encode())
        rows.sort()
    else:
        raise ValueError('unknown component')
    return hashlib.sha256(b''.join(rows)).hexdigest().encode('ascii')


def child(fd, component):
    require(Path.cwd() == Path('/mnt/stack/moved') and os.getuid() != 0 and
            socket.if_nameindex() == [(1, 'lo')] and not Path('/mnt/media').exists() and
            stat.S_ISREG(os.fstat(fd).st_mode) and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY,
            'private destination and read-only immutable root required')
    expected = receipt(component)
    disk = Path('services.raw')
    with disk.open('xb') as stream:
        stream.truncate(2 << 30)
        original = os.fstat(stream.fileno())
    private(disk)
    sp.run(['/usr/sbin/mke2fs', '-q', '-t', 'ext4', '-L', 'P0SITE', '-m', '0', '-E',
            'root_owner=0:0,root_perms=0700,lazy_itable_init=0,lazy_journal_init=0', disk], check=True)
    identity = disk_identity(disk, 'services')
    for action in ('interrupt', 'recover'):
        phase = component+'-'+action
        private(disk)
        require(os.path.samestat(original, disk.lstat()) and disk.stat().st_size == 2 << 30,
                'not the new invocation-local test disk')
        run = Path('run')
        run.mkdir(mode=0o700)
        try:
            with boot('services', phase, HERE/'component_guest.sh', image_fd=fd, expected=expected) as observed:
                require(observed == expected, 'unexpected component receipt')
        finally:
            run.rename(phase)
        verify_telemetry(bounded_bytes(Path(phase)/'services.jsonl', 1024**2), full_policy(8),
                         cut=action=='interrupt')
    require(identity == disk_identity(disk, 'services'), 'changed site disk')
    print(component, 'verified all 64 acknowledged records after guest loss; stopped disk clean', flush=True)


def admit(out):
    preflight(out)
    private(out.parent, True)
    require(not os.path.lexists(out) and shutil.disk_usage(out.parent).free >= 188 * 1024**3,
            'need a new component destination and 188 GiB free')


def launch(component, image, pin, out):
    receipt(component)
    admit(out)
    require(image.is_absolute() and image.resolve(strict=True) == image, 'expected canonical root')
    private(image)
    with os.fdopen(os.open(image, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and stat.S_IMODE(meta.st_mode) == 0o400 and
                meta.st_uid == os.getuid() and meta.st_nlink == 1, 'expected immutable root')
        fd = stream.fileno()
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_RDLCK)
        require(hashlib.file_digest(stream, 'sha256').hexdigest() == pin, 'wrong Services root')
        standalone(image)
        require(os.path.samestat(meta, image.lstat()) and os.fstat(fd).st_ctime_ns == meta.st_ctime_ns and
                fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_RDLCK, 'changed Services root before boot')
        admit(out)
        out.mkdir(mode=0o700)
        # Nothing from a site or a previous trial is exposed in the namespace.
        for part in ('image/ovmf_test.py', 'image/virtio_mem.py', 'image/cold-site.py',
                     'qualification/journey_core/disposable_vm.py', 'qualification/full_stack/elastic_memory.py',
                     'qualification/full_stack/elastic_guest.py', 'qualification/integrity/component_guest.sh',
                     'qualification/integrity/component_vm.py', 'qualification/integrity/guest_trial.py',
                     'qualification/integrity/generation.py', 'qualification/integrity/sqlite_audit.py',
                     'qualification/integrity/rehearse.py'):
            (out/part).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(HERE.parents[1]/part, out/part)
        sp.run([HERE.parent/'private-destination.sh', out, 'python3', '-IBu',
                'qualification/integrity/component_vm.py', '--child', str(fd), component], pass_fds=(fd,), check=True,
               stdin=sp.DEVNULL, timeout=1200)
        require(fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_RDLCK and
                os.path.samestat(meta, image.lstat()) and os.fstat(fd).st_ctime_ns == meta.st_ctime_ns,
                'changed Services root')


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1:2] == ['--child'] and len(sys.argv) == 4:
        child(int(sys.argv[2]), sys.argv[3])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('component', choices=('aof', 'office'))
        parser.add_argument('image', type=Path)
        parser.add_argument('pin')
        parser.add_argument('out', type=Path)
        launch(**vars(parser.parse_args()))

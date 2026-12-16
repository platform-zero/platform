#!/usr/bin/env python3
"""Offline signature inventory of /volumes on a stopped disposable P0SITE.

Never mount or open a database. Only inode numbers are fed to debugfs. Neither
application paths nor file contents are exported. Not a user-file admission rule.
"""
from collections import Counter
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import signal
import stat
import struct
import subprocess
import sys


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


@contextmanager
def reading(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    original = signal.getsignal(signal.SIGIO)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.getuid()
                and not before.st_mode & 0o077, 'private standalone file required')

        def conflict(*_):
            raise RuntimeError('writer requested access during inventory')

        signal.signal(signal.SIGIO, conflict)
        # debugfs may reopen the read-only descriptor. Prevent all writers.
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_RDLCK)
        yield fd
        require(fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_RDLCK and
                before.st_ctime_ns == os.fstat(fd).st_ctime_ns and os.path.samestat(before, path.lstat()),
                'inventory changed')
    finally:
        os.close(fd)
        signal.signal(signal.SIGIO, original)


def batch(fd, commands):
    result = subprocess.run(['/usr/sbin/debugfs', '-f', '-', f'/proc/self/fd/{fd}'],
                            input=b'\n'.join(commands)+b'\n', pass_fds=(fd,), capture_output=True,
                            check=True, timeout=90, env={'LC_ALL': 'C'})
    require(len(result.stderr.splitlines()) == 1 and result.stderr.startswith(b'debugfs '), 'debugfs error')
    initial, *replies = result.stdout.split(b'debugfs: ')
    require(not initial and len(replies) == len(commands), 'invalid debugfs framing')
    for cmd, reply in zip(commands, replies, strict=True):
        label, sep, data = reply.partition(b'\n')
        require(label == cmd and sep, 'invalid debugfs command response')
        yield data.strip(b'\n').splitlines()


def entries(fd, dirs):
    commands = [b'ls -p <%d>' % ino for ino, _ in dirs]
    for (ino, parent), lines in zip(dirs, batch(fd, commands), strict=True):
        require(lines and lines[0].startswith(b'/%d/' % ino), 'directory not readable')
        for line in lines:
            parts = line.split(b'/')
            require(len(parts) == 8 and not parts[0] and not parts[-1], 'unexpected ext4 directory record')
            _, num, mode, _, _, name, size, _ = parts
            if name in (b'.', b'..') or num == b'0':
                continue
            yield int(num), parent+(name,), int(mode, 8), int(size or 0)


def classify(path, *, workplace=False):
    if path == (b'jellyfin-config', b'data', b'jellyfin.db'):
        return 'jellyfin-library'
    # GuestHubRoster adds a third /home/jovyan for the separate notebook
    # journey. Only the two exact per-home locations are exceptions; do not
    # match their suffixes in arbitrary uploads or in the Hub controller.
    if path[0] in (b'alice', b'bob') or (not workplace and path[0] == b'notelab'):
        if path[1:] == (b'.ipython', b'profile_default', b'history.sqlite'):
            return 'private-ipython-history'
        if path[1:] == (b'.local', b'share', b'jupyter', b'nbsignatures.db'):
            return 'private-notebook-signatures'
    return 'unreviewed'


def inventory(path, *, workplace=False):
    with reading(path) as fd:
        return scan(fd, workplace=workplace)


def scan(fd, *, workplace=False):
    """Scan the same leased descriptor used for stopped filesystem checks."""
    require(fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_RDLCK, 'need a read lease')
    results = Counter()
    files = []
    sb = os.pread(fd, 1024, 1024)
    require(sb[56:58] == b'\x53\xef' and sb[120:136].rstrip(b'\0') == b'P0SITE' and
            struct.unpack_from('<H', sb, 58)[0] == 1 and not struct.unpack_from('<I', sb, 96)[0] & 4,
            'need a clean ext4 P0SITE')
    block_size = 1024 << struct.unpack_from('<I', sb, 24)[0]
    require(block_size in (1024, 2048, 4096), 'unsupported block size')
    dirs = [(ino, ()) for ino, parts, mode, _ in entries(fd, [(2, ())])
            if parts == (b'volumes',) and stat.S_ISDIR(mode)]
    require(len(dirs) == 1, 'no application volumes')
    visited = set()
    while dirs:
        group, dirs = dirs[:256], dirs[256:]
        for ino, _ in group:
            require(ino not in visited and len(visited) < 500000, 'invalid directory graph')
            visited.add(ino)
        for ino, parts, mode, size in entries(fd, group):
            if stat.S_ISDIR(mode):
                dirs.append((ino, parts))
            elif stat.S_ISREG(mode) and size >= 100:
                files.append((ino, parts))
    for start in range(0, len(files), 2048):
        group = files[start:start+2048]
        commands = [b'bmap <%d> 0' % ino for ino, _ in group]
        for (_, parts), lines in zip(group, batch(fd, commands), strict=True):
            require(len(lines) == 1 and lines[0].isdigit(), 'invalid block mapping')
            block = int(lines[0])
            if block:
                header = os.pread(fd, 16, block * block_size)
                require(len(header) == 16, 'unreadable first block')
                if header == b'SQLite format 3\0':
                    results[classify(parts, workplace=workplace)] += 1
    return dict(regularFilesAtLeast100Bytes=len(files), signatures=dict(results))


def paired_inventory(path):
    with reading(path) as fd:
        return paired_scan(fd)


def paired_scan(fd):
    """The integrated Workplace profile has Jellyfin and no notelab volume."""
    report = scan(fd, workplace=True)
    require(report['signatures'].get('jellyfin-library') == 1 and 'unreviewed' not in report['signatures'],
            'unexpected paired application SQLite inventory')
    return report


if __name__ == '__main__':
    report = inventory(Path(sys.argv[1]))
    print(json.dumps(report, sort_keys=True))
    sys.exit(int('unreviewed' in report['signatures']))

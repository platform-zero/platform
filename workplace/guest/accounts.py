#!/usr/bin/python3 -I
"""Reconstruct Linux accounts from root-only, durable issuer/subject bindings."""
import fcntl
import hashlib
import struct
import json
import os
from pathlib import Path
import pwd
import re
import subprocess


def principal(issuer, subject):
    return 'wp-' + hashlib.sha256((issuer + '\0' + subject).encode()).hexdigest()


def validate(rows):
    names, ids, subjects = set(), set(), set()
    if not isinstance(rows, list):
        raise ValueError('not a roster')
    for row in rows:
        name, uid = row['name'], row['uid']
        issuer, subject = row['issuer'], row['sub']
        if not (re.fullmatch('[a-z][a-z0-9_-]{0,30}', name) and type(uid) is int
                and 10000 <= uid < 20000 and re.fullmatch(r'https://[^\s\x00]+', issuer)
                and re.fullmatch(r'[^\s\x00]{1,255}', subject) and type(row['enabled']) is bool):
            raise ValueError('invalid account')
        if name in names or uid in ids or (issuer, subject) in subjects:
            raise ValueError('ambiguous binding')
        names.add(name)
        ids.add(uid)
        subjects.add((issuer, subject))
    return rows


def run(*command):
    subprocess.run(command, check=True, stdin=subprocess.DEVNULL)


def project(fd, number, gib, fresh):
    # Debian amd64 linux/fs.h struct fsxattr. Project accounting includes subordinate UIDs.
    get, put, inherit = 0x801c581f, 0x401c5820, 0x200
    attrs = bytearray(28)
    fcntl.ioctl(fd, get, attrs)
    if fresh:
        flags = struct.unpack_from('I', attrs)[0]
        struct.pack_into('I', attrs, 0, flags | inherit)
        struct.pack_into('I', attrs, 12, number)
        fcntl.ioctl(fd, put, attrs)
        fcntl.ioctl(fd, get, attrs)
    flags, _, _, actual = struct.unpack_from('IIII', attrs)
    if actual != number or not flags & inherit:
        raise RuntimeError('unmanaged storage; offline migration required')
    run('setquota', '-P', str(number), '0', str(gib * 1024**2), '0', '300000', '/work')


def storage(home, uid, fresh):
    # All lane homes share the existing 6 GiB limit. Podman keeps original and
    # keep-id shifted layers side by side, including during stopped replacement.
    # Give only that account's engine tree a separate bounded project. Never
    # retag a populated tree or walk a returning account's symlinks as root.
    flags=os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd=os.open(home,flags)
    try:
        project(fd,uid,6,fresh)
        for part in ('.local','share','containers'):
            if fresh: os.mkdir(part,0o700,dir_fd=fd)
            child=os.open(part,flags,dir_fd=fd)
            os.close(fd);fd=child
            if fresh: os.fchown(fd,uid,uid)
            info=os.fstat(fd)
            if info.st_uid!=uid or info.st_mode&0o022:
                raise PermissionError('unsafe container storage')
        project(fd,uid+20000,8,fresh)
    finally:
        os.close(fd)


def provision(row):
    name, uid = row['name'], row['uid']
    home = Path('/work/home') / name
    # No subuid overlap, including after a disabled principal is restored.
    lo = 100000 + (uid - 10000) * 65536
    span = f'{lo}-{lo + 65535}'
    try:
        user = pwd.getpwnam(name)
    except KeyError:
        run('groupadd', '-g', str(uid), name)
        run('useradd', '-M', '-d', str(home), '-u', str(uid), '-g', name, '-G', 'workplace',
            '-K', 'SUB_UID_COUNT=0', '-K', 'SUB_GID_COUNT=0', '-s', '/bin/dash', name)
        run('usermod', '--add-subuids', span, '--add-subgids', span, name)
        user = pwd.getpwnam(name)
    if (user.pw_uid, user.pw_gid, user.pw_dir) != (uid, uid, str(home)):
        raise RuntimeError('account conflict')
    fresh = not home.exists()
    if fresh:
        home.mkdir(mode=0o700)
    storage(home, uid, fresh)
    if fresh:
        os.chown(home, uid, uid)
    if home.is_symlink() or home.stat().st_uid != uid or home.stat().st_mode & 0o077:
        raise RuntimeError('unsafe home')
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from provider import prepare
    providers = prepare(Path('/run/workplace/providers'), uid)
    target = Path('/run/workplace/principals') / name
    if row['enabled']:
        target.write_text(principal(row['issuer'], row['sub']) + '\n')
        target.chmod(0o644)
        run('loginctl', 'enable-linger', name)
    else:
        target.unlink(missing_ok=True)
        (providers/'bedrock.json').unlink(missing_ok=True)


if __name__ == '__main__':
    if not os.path.ismount('/work') or os.geteuid() != 0:
        raise SystemExit('missing work disk or privilege')
    for directory in ('/run/workplace', '/run/workplace/principals', '/work/home'):
        Path(directory).mkdir(mode=0o755, exist_ok=True)
    path = Path('/work/accounts.json')
    if path.is_symlink() or path.stat().st_uid or path.stat().st_mode & 0o077:
        raise SystemExit('unsafe roster')
    for record in validate(json.loads(path.read_bytes())):
        provision(record)

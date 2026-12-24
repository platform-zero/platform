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
import stat
import subprocess
import tempfile


ROSTER = Path('/work/accounts.json')
MAX_ROSTER = 16 * 1024 * 1024


def principal(issuer, subject):
    return 'wp-' + hashlib.sha256((issuer + '\0' + subject).encode()).hexdigest()


def validate(rows):
    names, ids, subjects = set(), set(), set()
    if not isinstance(rows, list) or len(rows) > 10000:
        raise ValueError('not a roster')
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {'name', 'uid', 'issuer', 'sub', 'enabled'}
                or not all(isinstance(row[key], str) for key in ('name', 'issuer', 'sub'))):
            raise ValueError('invalid account fields')
        name, uid = row['name'], row['uid']
        issuer, subject = row['issuer'], row['sub']
        if not (re.fullmatch('[a-z][a-z0-9_-]{0,30}', name) and type(uid) is int
                and 10000 <= uid < 20000 and re.fullmatch(r'https://[^\s\x00]+', issuer)
                and re.fullmatch(r'[^\s\x00]{1,255}', subject) and type(row['enabled']) is bool):
            raise ValueError('invalid account')
        # An escaped unpaired surrogate must not be persisted and later fail
        # when deriving the UTF-8 SSH principal on another boot.
        principal(issuer, subject)
        if name in names or uid in ids or (issuer, subject) in subjects:
            raise ValueError('ambiguous binding')
        names.add(name)
        ids.add(uid)
        subjects.add((issuer, subject))
    return rows


def _unique_fields(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError('duplicate account field')
    return row


def read_roster(path=ROSTER):
    # Boot, suspension, enrollment and both delivery helpers must agree on
    # the same private file. Read the checked descriptor, never reopen by name.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or not 0 < info.st_size <= MAX_ROSTER):
            raise PermissionError('unsafe roster')
        data = stream.read(info.st_size + 1)
        if (len(data) != info.st_size or os.fstat(fd).st_ctime_ns != info.st_ctime_ns
                or not os.path.samestat(info, path.lstat())):
            raise RuntimeError('roster changed during read')
    return validate(json.loads(data.decode('utf-8'), object_pairs_hook=_unique_fields))


def assurance(rows, pins):
    # Independent, credential-free commissioning record. A returning login
    # or a matching display name cannot establish this identity.
    names = {'caowner','capeer'}
    if ({p['name'] for p in validate(pins)}!=names or len({p['issuer'] for p in pins})!=1
            or not all(p['enabled'] for p in pins)):
        raise PermissionError('invalid assurance enrollment')
    active = {}
    for pin in pins:
        row, = [r for r in validate(rows) if r['name']==pin['name']]
        if dict(row,enabled=True)!=pin:
            raise PermissionError('changed assurance account')
        if row['enabled']:
            active[row['name']] = principal(row['issuer'],row['sub'])
    return active


def project_assurance(rows):
    dest = Path('/run/workplace/assurance')
    dest.mkdir(mode=0o755,exist_ok=True)
    for name in ('caowner','capeer'):
        (dest/name).unlink(missing_ok=True)
    pins = Path('/work/peer/assurance.json')
    if not os.path.lexists(pins):
        return
    if not Path('/run/workplace/peer.pem').is_file():
        raise PermissionError('missing assurance network')
    for name, identity in assurance(rows,read_roster(pins)).items():
        with (dest/name).open('x') as out:
            out.write('from="10.77.0.1" '+identity+'\n')
        (dest/name).chmod(0o644)


def save_roster(rows, path=ROSTER):
    # Caller holds control.lock. Never publish a roster we cannot read on boot.
    data = json.dumps(validate(rows)).encode('ascii')
    if len(data) > MAX_ROSTER:
        raise ValueError('roster too large')
    out = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with out:
            os.fchmod(out.fileno(), 0o600)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(out.name, path)
    except BaseException:
        Path(out.name).unlink(missing_ok=True)
        raise
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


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


def require_home(home, create):
    if home.parent.is_symlink() or home.is_symlink():
        raise RuntimeError('unsafe home path')
    if create and home.exists():
        raise RuntimeError('first admission cannot adopt existing home')
    if not create and not home.is_dir():
        raise RuntimeError('returning home missing; restore before login')


def provision(row, *, create=False):
    name, uid = row['name'], row['uid']
    home = Path('/work/home') / name
    require_home(home, create)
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
    if create:
        home.mkdir(mode=0o700)
    storage(home, uid, create)
    if create:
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
    rows = read_roster()
    # Only explicit admission creates homes. A boot cannot recover a missing
    # home by presenting a marker on the data disk.
    for record in rows:
        require_home(Path('/work/home') / record['name'], False)
    project_assurance(rows)
    for record in rows:
        provision(record)

"""Cold, single-host A/B rehearsal. No live boot, automatic fallback or disk repair.

Only CURRENT selects a cut. Callers must keep the whole deployment offline and
fence every external effect until promotion. A trial may touch only its private
candidate. This module deliberately has no command for rewinding a live site.
"""
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import subprocess as sp

cold = runpy.run_path(str(Path(__file__).resolve().parents[2]/'image/cold-site.py'))
LABELS = {'services': b'P0SITE', 'workplace': b'P0WORK'}


class Invalid(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Invalid(message)


def private(path, directory=False):
    st = path.lstat()
    require(st.st_uid == os.getuid() and not st.st_mode & 0o077, 'not private or not owned')
    require(stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1,
            'unexpected file type or link')


@contextmanager
def locked(store):
    private(store, True)
    with cold['opened'](store, os.O_DIRECTORY | os.O_RDONLY) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def canonical(data):
    return (json.dumps(data, sort_keys=True, separators=(',', ':'))+'\n').encode('ascii')


def bounded_bytes(path, limit):
    """Read only the private regular file admitted at this path."""
    before = stamp(path)
    with cold['opened'](path, os.O_RDONLY | os.O_NONBLOCK) as fd:
        cold['check_file'](fd)
        meta = os.fstat(fd)
        require(os.path.samestat(meta, path.lstat()) and 0 < meta.st_size <= limit, 'invalid receipt size or inode')
        data = os.read(fd, limit + 1)
        require(len(data) == meta.st_size and stamp(path) == before, 'changed receipt')
        return data


def pinned_bytes(path, pin, limit):
    """Parse or copy only the bytes checked."""
    data = bounded_bytes(path, limit)
    require(hashlib.sha256(data).hexdigest() == pin, 'unreviewed receipt')
    return data


def pinned_json(path, pin, limit=4096):
    data = pinned_bytes(path, pin, limit)
    value = json.loads(data)
    require(data == canonical(value), 'noncanonical receipt')
    return value


def stamp(path):
    """Detect an inode replacement or metadata/content change while fenced."""
    private(path)
    meta = path.lstat()
    return meta.st_dev, meta.st_ino, meta.st_ctime_ns


def durable(path, data):
    with path.open('xb') as out:
        os.fchmod(out.fileno(), 0o600)
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def clone(source, destination, *, custody=None):
    # Use the leased descriptor throughout. Copy sparse raw disks without
    # reflinks, hard links, backing files, or a second open by pathname.
    disk = custody is not None
    flags = os.O_RDWR if disk else os.O_RDONLY
    with ExitStack() as transient:
        # Hold both original disk leases until the selector is durable, not
        # just while copying. A late writer invalidates the entire trial.
        stack = custody if disk else transient
        src = stack.enter_context(cold['opened'](source, flags | os.O_NONBLOCK))
        cold['check_file'](src)
        if disk:
            private(source)
            stack.enter_context(cold['cold_lease'](src))
        with destination.open('xb') as out:
            os.fchmod(out.fileno(), 0o600 if disk else 0o400)
            size = os.fstat(src).st_size
            require(size > 0, 'empty source')
            offset = 0
            while offset < size:
                try:
                    pos = os.lseek(src, offset, os.SEEK_DATA)
                except OSError as e:
                    if e.errno == errno.ENXIO:
                        break
                    raise
                end = os.lseek(src, pos, os.SEEK_HOLE)
                require(pos < end <= size, 'invalid extent')
                while pos < end:
                    n = os.copy_file_range(src, out.fileno(), min(16 << 20, end-pos), pos, pos)
                    require(n > 0, 'short clone')
                    pos += n
                offset = end
            out.truncate(size)
            os.fsync(out.fileno())
            if disk:
                require(fcntl.fcntl(src, fcntl.F_GETLEASE) == fcntl.F_WRLCK, 'lost disk lease')
                return src


def disk_uuid(fd, role):
    cold['check_file'](fd)
    ident = cold['check_site'](fd, label=LABELS[role])
    require(ident.int, 'empty filesystem identity')
    return str(ident)


def filesystem_uuid(path, role):
    with cold['opened'](path, os.O_RDONLY | os.O_NONBLOCK) as fd:
        return disk_uuid(fd, role)


def stopped_disk(path, role, *, audit=False, expected=None):
    """Check one inode under one read lease, including any pin and inventory."""
    from sqlite_audit import reading, paired_scan
    require(not audit or role == 'services', 'not an application disk')
    with reading(path) as fd:
        if expected is not None:
            with os.fdopen(os.dup(fd), 'rb') as stream:
                require(hashlib.file_digest(stream, 'sha256').hexdigest() == expected, 'cold disk pin mismatch')
        ident = disk_uuid(fd, role)
        status = sp.run(['/usr/sbin/e2fsck', '-fn', f'/proc/self/fd/{fd}'], pass_fds=(fd,),
                        stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=600)
        require(status.returncode == 0, 'filesystem not clean')
        report = paired_scan(fd) if audit else None
    return ident, report


def disk_identity(path, role):
    return stopped_disk(path, role)[0]


def paired_plan(runner):
    # Only the public inventory, never executable code from a supplied run.
    path=Path(__file__).resolve().parents[2]/'workplace/tests/workplace_plan.py'
    return runpy.run_path(str(path))['contract'](runner)


def paired_attempt(folder, *, expected=None):
    """The plan describes one development pair, not a qualification result."""
    raw = bounded_bytes(folder/'attempt.json', 65536)
    attempt_pin = hashlib.sha256(raw).hexdigest()
    require(expected is None or attempt_pin == expected, 'wrong paired attempt')
    attempt = json.loads(raw)
    require(raw == json.dumps(attempt, indent=2).encode() and
            set(attempt) == {'control', 'images', 'plan'} and attempt['control'] == 'integrated-native',
            'wrong site profile')
    plan = attempt['plan']
    require(isinstance(plan,dict), 'wrong paired plan')
    pin = plan.pop('planSha256',None)
    runner = plan.get('runnerSha256')
    require(isinstance(runner,str) and re.fullmatch('[a-f0-9]{64}',runner) and
            canonical(plan) == canonical(paired_plan(runner)) and
            pin == hashlib.sha256(canonical(plan).rstrip()).hexdigest(), 'wrong paired plan')
    images = attempt['images']
    require(set(images) == LABELS.keys() and all(re.fullmatch('[a-f0-9]{64}', p) for p in images.values()),
            'invalid paired images')
    return attempt_pin, images


def seal_inputs(folder):
    """Bind both clean stopped disks to one run, holding both leases until publication."""
    disks = {'services': folder/'services.raw', 'workplace': folder/'work.raw'}
    with locked(folder), ExitStack() as held:
        require(not os.path.lexists(folder/'stopped.json'), 'run already sealed')
        task = folder/'donetick.sha256'
        watched = {p: stamp(p) for p in [folder/'attempt.json', task, *disks.values()]}
        attempt, images = paired_attempt(folder)
        completion = bounded_bytes(task, 64)
        require(re.fullmatch(rb'[a-f0-9]{64}', completion), 'invalid owner completion witness')
        roles = {}
        receipt = dict(format='p0-paired-source-1', roles=roles, attempt=attempt, completion=completion.decode('ascii'))
        device = folder/'device.age'
        require(os.path.lexists(device) == ('P0_DISPOSABLE_RECIPIENT' in os.environ), 'unexpected device fixture')
        if os.path.lexists(device):
            watched[device] = stamp(device)
            receipt['device'] = hashlib.sha256(bounded_bytes(device, 4095)).hexdigest()
        # debugfs and fsck need read access before the exclusive leases. Any
        # change since admission (including rename over a checked file) refuses.
        for role, path in disks.items():
            ident, report = stopped_disk(path, role, audit=role=='services')
            roles[role] = dict(uuid=ident, image=images[role])
            if role == 'services':
                receipt['inventory'] = report
        require(len({r['uuid'] for r in roles.values()}) == 2, 'duplicate disk identities')
        descriptors = {}
        for role, path in disks.items():
            fd = held.enter_context(cold['opened'](path, os.O_RDWR | os.O_NONBLOCK))
            cold['check_file'](fd)
            held.enter_context(cold['cold_lease'](fd))
            require(os.path.samestat(os.fstat(fd), path.lstat()) and stamp(path) == watched[path],
                    'disk changed during stopped checks')
            descriptors[role] = fd
        for role, fd in descriptors.items():
            os.fsync(fd)
            with os.fdopen(os.dup(fd), 'rb') as stream:
                roles[role]['disk'] = hashlib.file_digest(stream, 'sha256').hexdigest()
        body = canonical(receipt)
        with cold['new_output'](folder/'stopped.json') as fd:
            require(os.write(fd, body) == len(body), 'short receipt write')
            require(os.path.lexists(device) == (device in watched) and
                    all(stamp(p) == value for p, value in watched.items()) and
                    all(fcntl.fcntl(d, fcntl.F_GETLEASE) == fcntl.F_WRLCK for d in descriptors.values()),
                    'paired inputs changed during seal')
    print('stopped disk receipt', hashlib.sha256(body).hexdigest(), flush=True)


def standalone(path):
    info = json.loads(sp.check_output(['qemu-img', 'info', '-f', 'qcow2', '--output=json', path],
                                      stdin=sp.DEVNULL, stderr=sp.DEVNULL, timeout=60))
    require('backing-filename' not in info and 'data-file' not in info['format-specific']['data']
            and not info.get('snapshots') and not info.get('dirty-flag'), 'not a standalone image')
    sp.run(['qemu-img', 'check', '-q', '-f', 'qcow2', path], check=True, timeout=300)


@dataclass(frozen=True)
class Pair:
    image: Path
    disk: Path


def paths(folder, role):
    return Pair(folder/(role+'.qcow2'), folder/(role+'.raw'))


def inspect(pair, role, pins):
    private(pair.image)
    private(pair.disk)
    require(not pair.image.stat().st_mode & 0o222 and digest(pair.image) == pins['image'], 'root pin mismatch')
    require(isinstance(pins['disk'], str) and re.fullmatch('[a-f0-9]{64}', pins['disk']), 'invalid cold disk pin')
    standalone(pair.image)
    return stopped_disk(pair.disk, role, expected=pins['disk'])[0]


def initialize(store):
    """Exclusive first claim. A missing selector is never permission to reinstall."""
    private(store.parent, True)
    store.mkdir(mode=0o700)
    with locked(store) as fd:
        durable(store/'CURRENT', b'empty\n')
        os.fsync(fd)
    with cold['opened'](store.parent, os.O_DIRECTORY | os.O_RDONLY) as parent:
        os.fsync(parent)


def cut_members(folder):
    private(folder, True)
    members = {folder/'cut.json'} | {folder/(r+s) for r in LABELS for s in ('.raw', '.qcow2')}
    require(set(folder.iterdir()) == members, 'unexpected cut files')
    return members


def current(store, *, watched=None):
    """Validate the entire selection; never scan other directories for a fallback."""
    pointer = store/'CURRENT'
    require(os.path.lexists(pointer), 'missing original selector')
    if watched is None:
        watched = {}
    watched[pointer] = stamp(pointer)
    require(pointer.stat().st_size in (6,65), 'invalid cut selector')
    token = bounded_bytes(pointer, 65).decode('ascii')
    if token == 'empty\n':
        require(stamp(pointer) == watched[pointer], 'changed empty selector')
        return None
    require(re.fullmatch('[a-f0-9]{64}\n', token), 'invalid cut selector')
    folder = store/token.rstrip()
    # Admit the whole set before the first long hash. Even an equal-byte
    # replacement of an earlier member invalidates this observation.
    watched.update({path: stamp(path) for path in cut_members(folder)})
    data = pinned_json(folder/'cut.json', folder.name, 4095)
    require(data['format'] == 'p0-cold-trial-1' and set(data['roles']) == LABELS.keys(), 'wrong cut format')
    for role, entry in data['roles'].items():
        require(inspect(paths(folder, role), role, entry) == entry['uuid'], 'identity changed')
    cut_members(folder)
    require(all(stamp(p) == value for p, value in watched.items()), 'changed cut during inspection')
    return folder.name, data['roles']


def selected(store):
    with locked(store):
        return current(store)


def publish(store, expected, releases, trial, *, install=None, proof=None, checkpoint=lambda _: None):
    """Publish a stopped pair after synchronous, isolated trial and clean stop.

    releases: role -> (reviewed QCOW2 path, expected SHA-256)
    install: first cut only; role -> (private stopped raw disk, expected SHA-256)
    trial: trusted harness; return True only after independent app & stop checks.
    proof: optional bounded public readback metadata, included in the atomic cut.
    On *any* error read selected() before deciding what happened. Do not replay.
    """
    with locked(store) as parent, ExitStack() as custody:
        # A directory flock coordinates publishers, but cannot prevent another
        # process from renaming a file over CURRENT or an immutable image.
        watched = {}
        old = current(store, watched=watched)
        require((old[0] if old else None) == expected, 'stale cut')
        require(set(releases) == LABELS.keys() and ((old and install is None) or
                (not old and install and set(install) == LABELS.keys())), 'incomplete or mixed pair')
        tag = secrets.token_hex(16)
        stage = store/('.trial-'+tag)
        stage.mkdir(mode=0o700)
        pairs = {r: paths(stage, r) for r in LABELS}
        entries, leased = {}, {}
        staged, trial_disks = {}, {}
        for role, pair in pairs.items():
            root, pin = releases[role]
            disk, cut = (paths(store/expected, role).disk, old[1][role]['disk']) if old else install[role]
            if not old:
                watched[disk] = stamp(disk)
            clone(root, pair.image)
            leased[disk] = clone(disk, pair.disk, custody=custody)
            require(stamp(disk) == watched[disk] and os.path.samestat(os.fstat(leased[disk]), disk.lstat()),
                    'original disk changed before trial')
            trial_disks[role] = pair.disk.lstat()
            staged[pair.image.name] = stamp(pair.image)
            entry = entries[role] = dict(image=pin, disk=cut)
            entry['uuid'] = inspect(pair, role, entry)
            checkpoint(role+'-copied')
        require(len({v['uuid'] for v in entries.values()}) == 2, 'duplicate disk identities')
        require(trial(dict(pairs)) is True, 'candidate not witnessed')
        # The trial can write each clone but must not exchange it for a
        # different inode, even one with the same filesystem UUID.
        for role, pair in pairs.items():
            staged[pair.disk.name] = stamp(pair.disk)
            require(os.path.samestat(trial_disks[role], pair.disk.lstat()), 'trial disk replaced')
        checkpoint('trial-returned')
        # Trial must have relinquished both raw files. No future public writer
        # may attach until the selector has been committed and synced.
        for role, pair in pairs.items():
            entry = entries[role]
            private(pair.disk)
            private(pair.image)
            require(not pair.image.stat().st_mode & 0o222 and digest(pair.image)==entry['image'], 'root pin mismatch')
            standalone(pair.image)
            # fsck needs to open the disk. Check the same inode/metadata once
            # the exclusive lease is acquired and keep it until parent sync.
            before = pair.disk.lstat()
            require(disk_identity(pair.disk,role)==entry['uuid'], 'candidate changed filesystem identity')
            fd = custody.enter_context(cold['opened'](pair.disk, os.O_RDWR | os.O_NONBLOCK))
            custody.enter_context(cold['cold_lease'](fd))
            leased[pair.disk] = fd
            require(staged[pair.disk.name] == stamp(pair.disk), 'trial disk changed after readback')
            after = os.fstat(fd)
            require(os.path.samestat(before, after) and before.st_ctime_ns==after.st_ctime_ns,
                    'candidate changed during checks')
            os.fsync(fd)
            with os.fdopen(os.dup(fd), 'rb') as stream:
                entry['disk'] = hashlib.file_digest(stream, 'sha256').hexdigest()
        require({p.name for p in stage.iterdir()} == {p.name for pair in pairs.values() for p in (pair.image,pair.disk)},
                'unexpected trial artifacts')
        body = canonical(dict(format='p0-cold-trial-1', previous=expected, roles=entries, nonce=tag, proof=proof))
        require(len(body) < 4096, 'oversized cut manifest')
        durable(stage/'cut.json', body)
        staged['cut.json'] = stamp(stage/'cut.json')
        with cold['opened'](stage, os.O_DIRECTORY | os.O_RDONLY) as fd:
            os.fsync(fd)
        token = hashlib.sha256(body).hexdigest()
        require(not os.path.lexists(store/token), 'cut collision')
        stage.rename(store/token)
        os.fsync(parent)
        checkpoint('generation-synced')
        pointer = store/('.select-'+tag)
        durable(pointer, (token+'\n').encode('ascii'))
        watched[pointer] = stamp(pointer)
        checkpoint('selector-synced')
        # A late extra file would make the newly selected cut unreadable.
        # Check both namespaces immediately before the selector exchange.
        cut_members(store/token)
        if old:
            cut_members(store/expected)
        watched.update({store/token/name: value for name, value in staged.items()})
        require(all(os.path.lexists(path) and stamp(path) == value for path, value in watched.items()),
                'publication inputs changed during trial')
        for path, fd in leased.items():
            if path.parent == stage:
                path = store/token/path.name
            require(os.path.samestat(path.lstat(), os.fstat(fd)) and
                    fcntl.fcntl(fd, fcntl.F_GETLEASE) == fcntl.F_WRLCK, 'leased disk changed during trial')
        os.replace(pointer, store/'CURRENT')
        checkpoint('selector-replaced')
        os.fsync(parent)
        checkpoint('committed')
        return token

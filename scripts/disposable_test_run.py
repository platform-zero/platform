"""Owner side of the private-generation test workspace. No native cleanup authority.

The caller holds the workspace's POSIX lock through admission, the exercise and
handoff. A separate maintenance implementation authenticates its own authority,
original owner/child state and disposition, fences, and returns only a verified
cleanup receipt. This module never constructs a removal command or a cleanup ACK.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat


_SCOPE = 'private-generation-test/v1'
_CANONICAL_WORKSPACE = 'private-generation-canonical-test-workspace'
_GENERATION = re.compile(r'q-[a-f0-9]{12}\Z')
_SHA = re.compile(r'[a-f0-9]{64}\Z')
_REASON = re.compile(r'[a-z][a-z0-9._-]{0,119}\Z')
_MAX_RECORD = 16384


class CleanupBlocked(RuntimeError):
    """Block future allocation in this workspace; do not downgrade to a pass."""


@dataclass(frozen=True)
class MaintenanceState:
    enrollment_sha256: str
    clearance_sha256: str | None = None
    blocker: str | None = None


@dataclass(frozen=True)
class Enrollment:
    directory: Path
    generation: str
    sha256: str

    @property
    def disposition(self):
        return self.directory / 'disposition.json'

    @property
    def retirement_request(self):
        return self.directory / 'retirement-request.json'


def _encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _directory(path):
    st = path.lstat()
    if path.resolve(strict=True) != path or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise CleanupBlocked('untrusted-test-workspace')
    return st


def _fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _file(fd):
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077:
        raise CleanupBlocked('untrusted-test-workspace-record')
    return st


def _read(path, limit=_MAX_RECORD):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        st = _file(stream.fileno())
        raw = stream.read(limit + 1)
        if not 0 < len(raw) == st.st_size <= limit:
            raise CleanupBlocked('damaged-test-workspace-record')
    try:
        value = json.loads(raw)
    except (UnicodeError, ValueError) as error:
        raise CleanupBlocked('damaged-test-workspace-record') from error
    if not isinstance(value, dict) or _encoded(value) != raw:
        raise CleanupBlocked('noncanonical-test-workspace-record')
    return value, _digest(raw)


def _observed_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        st = _file(stream.fileno())
        raw = stream.read(4194305)
        again = _file(stream.fileno())
        if not 0 < len(raw) == st.st_size <= 4194304 or (st.st_mtime_ns, st.st_ctime_ns, st.st_size) != (
                again.st_mtime_ns, again.st_ctime_ns, again.st_size) or not os.path.samestat(st, path.lstat()):
            raise CleanupBlocked('test-preparation-file-unobserved')
    return st, _digest(raw)


def _save(path, value, limit=_MAX_RECORD):
    raw = _encoded(value)
    if len(raw) > limit:
        raise ValueError('oversized test workspace record')
    with os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    _fsync_directory(path.parent)
    return _digest(raw)


def _original_owner():
    pid = os.getpid()
    ticks = int(Path('/proc/self/stat').read_text().rsplit(') ', 1)[1].split()[19])
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    pidns = Path('/proc/self/ns/pid').stat()
    if not re.fullmatch(r'[a-f0-9-]{36}', boot) or pid <= 1 or ticks <= 0:
        raise CleanupBlocked('original-test-owner-identity-unavailable')
    return {'bootId': boot, 'pid': pid, 'startTicks': ticks, 'pidNamespace': [pidns.st_dev, pidns.st_ino]}


@contextmanager
def _workspace_lock(root):
    # lockf alone is process-scoped: another thread could enter and close a second
    # fd for workspace.lock, silently releasing the first owner's JVM-visible lock.
    # Take an open-description flock on the directory BEFORE opening that file.
    directory = os.open(root, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise CleanupBlocked('test-workspace-already-owned') from error
        inode = os.fstat(directory)
        if not os.path.samestat(inode, _directory(root)):
            raise CleanupBlocked('test-workspace-lock-changed')
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
        with os.fdopen(os.open('workspace.lock', flags, 0o600, dir_fd=directory), 'r+b') as stream:
            st = _file(stream.fileno())
            try:
                fcntl.lockf(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise CleanupBlocked('test-workspace-already-owned') from error
            if not os.path.samestat(inode, _directory(root)) or not os.path.samestat(st, (root / 'workspace.lock').lstat()):
                raise CleanupBlocked('test-workspace-lock-changed')
            os.fsync(directory)
            yield stream
    finally:
        # Closing, rather than explicitly unlocking, preserves the parent's flock
        # if a forked child unwinds its inherited context manager.
        os.close(directory)


class Workspace:
    def __init__(self, root, lock, maintenance, store='LEGACY'):
        self.root = root
        self._store = store
        self._pid = os.getpid()
        self._lock = lock
        st = _directory(root)
        self._identity = [st.st_dev, st.st_ino]
        self._maintenance = maintenance
        self._current = None
        self._retiring = False

    @classmethod
    @contextmanager
    def held(cls, root, maintenance, *, store='LEGACY'):
        """`maintenance` must be a separate, independently authorized controller client.

        preflight(root) refuses if this exact workspace/test store cannot be cleaned.
        reconcile(enrollment, cause) returns verified evidence, never inferred from
        a process exit or from the test owner's request alone.
        """
        root = Path(root)
        # Never reinterpret a legacy set of receipts as canonical (or vice versa).
        # The controller separately authenticates the full path and store before effects.
        if store not in ('LEGACY', 'CANONICAL_V2') or (root.name == _CANONICAL_WORKSPACE) != (store == 'CANONICAL_V2'):
            raise CleanupBlocked('mismatched-test-workspace-store')
        _directory(root.parent)
        try:
            root.mkdir(mode=0o700)
        except FileExistsError:
            pass
        else:
            _fsync_directory(root.parent)
        with _workspace_lock(root) as stream:
            workspace = cls(root, stream, maintenance, store)
            workspace._reconcile_previous()
            maintenance.preflight(root)
            yield workspace

    def _require_held(self):
        if self._pid != os.getpid():
            raise CleanupBlocked('test-workspace-owner-changed')
        st = _directory(self.root)
        lock = self.root / 'workspace.lock'
        if self._lock.closed or self._identity != [st.st_dev, st.st_ino] or not os.path.samestat(_file(self._lock.fileno()), lock.lstat()):
            raise CleanupBlocked('test-workspace-lock-changed')

    def _reconcile_previous(self):
        self._require_held()
        for path in sorted(self.root.iterdir()):
            if path.name == 'workspace.lock':
                continue
            if not _GENERATION.fullmatch(path.name):
                raise CleanupBlocked('unknown-test-workspace-entry')
            _directory(path)
            try:
                record, digest = _read(path / 'disposition.json')
            except FileNotFoundError as error:
                raise CleanupBlocked(f'{path.name}: interrupted-enrollment') from error
            artifact = self.root.parent / ('p0v3-generation-' + path.name[2:])
            expected = {'schemaVersion': 1, 'scope': _SCOPE, 'disposition': 'DISPOSABLE', 'generation': path.name,
                        'artifact': str(artifact), 'workspace': str(self.root), 'workspaceIdentity': self._identity,
                        'store': self._store}
            if (set(record) != set(expected) | {'definitionSha256', 'owner'} or
                    any(record[k] != value for k, value in expected.items()) or
                    not isinstance(record['owner'], dict) or not isinstance(record['definitionSha256'], str) or
                    not _SHA.fullmatch(record['definitionSha256'])):
                raise CleanupBlocked(f'{path.name}: foreign-test-disposition')
            e = Enrollment(path, path.name, digest)
            try:
                request, _ = _read(e.retirement_request)
            except FileNotFoundError:
                cause = 'ABANDONED'  # Authority must prove the original owner/children are gone.
            else:
                if (set(request) != {'schemaVersion', 'generation', 'enrollmentSha256', 'outcome', 'bundleSha256'} or
                        request['schemaVersion'] != 1 or request['generation'] != e.generation or
                        request['enrollmentSha256'] != e.sha256 or request['outcome'] not in ('PASS', 'FAIL', 'CANCEL') or
                        request['bundleSha256'] is not None and (not isinstance(request['bundleSha256'], str) or
                                                                 not _SHA.fullmatch(request['bundleSha256']))):
                    raise CleanupBlocked(f'{e.generation}: foreign-retirement-request')
                cause = request['outcome']
            self._reconcile(e, cause)

    def enroll(self, generation, artifact, definition_sha256):
        self._require_held()
        if self._current is not None or not _GENERATION.fullmatch(generation) or not _SHA.fullmatch(definition_sha256):
            raise CleanupBlocked('invalid-or-duplicate-test-enrollment')
        artifact = Path(artifact)
        if artifact.parent != self.root.parent or artifact.name != 'p0v3-generation-' + generation[2:]:
            raise CleanupBlocked('test-artifact-outside-fixed-workspace')
        owner = _original_owner()
        path = self.root / generation
        path.mkdir(mode=0o700)
        _fsync_directory(self.root)
        digest = _save(path / 'disposition.json', {
            'schemaVersion': 1, 'scope': _SCOPE, 'disposition': 'DISPOSABLE',
            'generation': generation, 'artifact': str(artifact), 'workspace': str(self.root),
            'workspaceIdentity': self._identity, 'definitionSha256': definition_sha256,
            'store': self._store, 'owner': owner,
        })
        self._current = Enrollment(path, generation, digest)
        return self._current

    def _require_active(self, enrollment):
        self._require_held()
        if self._current is None or enrollment != self._current:
            raise CleanupBlocked('foreign-test-enrollment')
        if self._retiring:
            raise CleanupBlocked('test-retirement-already-started')
        try:
            enrollment.retirement_request.lstat()
        except FileNotFoundError:
            return
        raise CleanupBlocked('test-retirement-already-started')

    def allocate_artifact(self, enrollment, artifact):
        self._require_active(enrollment)
        declared, digest = _read(enrollment.disposition)
        if enrollment != self._current or digest != enrollment.sha256 or str(artifact) != declared['artifact']:
            raise CleanupBlocked('foreign-test-artifact')
        paths = [(artifact, 'EVIDENCE'), (artifact / 'home', 'DISPOSABLE'), (artifact / 'tmp', 'DISPOSABLE')]
        resources = [{'path': str(path), 'kind': 'RUN_DIRECTORY', 'disposition': disposition}
                     for path, disposition in paths]
        original = _save(enrollment.directory / 'artifact-intent.json', {'schemaVersion': 1,
                         'enrollmentSha256': enrollment.sha256, 'resources': resources})
        observed = []
        for (path, _), row in zip(paths, resources):
            path.mkdir(mode=0o700)
            _fsync_directory(path.parent)
            st = _directory(path)
            observed.append(dict(row, device=st.st_dev, inode=st.st_ino))
        _save(enrollment.directory / 'artifact-ack.json', {'schemaVersion': 1,
              'intentSha256': original, 'resources': observed})

    def prepare_intent(self, enrollment, generation_root, member_paths):
        self._require_active(enrollment)
        if enrollment != self._current or generation_root.name != enrollment.generation:
            raise CleanupBlocked('foreign-test-preparation')
        resources = [{'kind': 'GENERATION_DIRECTORY', 'path': str(generation_root), 'disposition': 'EVIDENCE'}]
        for directory, manifest in member_paths:
            if not directory.name.startswith(enrollment.generation + '-') or manifest != directory.with_suffix('.json'):
                raise CleanupBlocked('foreign-test-member-preparation')
            resources += [{'kind': 'MEMBER_DIRECTORY', 'path': str(directory), 'disposition': 'RETAINED_DATA'},
                          {'kind': 'MEMBER_MANIFEST', 'path': str(manifest), 'disposition': 'EVIDENCE'}]
        for row in resources:
            try:
                Path(row['path']).lstat()
            except FileNotFoundError:
                continue
            raise CleanupBlocked('test-preparation-destination-already-exists')
        _save(enrollment.directory / 'prepare-intent.json', {'schemaVersion': 1,
              'enrollmentSha256': enrollment.sha256, 'resources': resources})

    def acknowledge_prepare(self, enrollment, bundle_sha256):
        self._require_active(enrollment)
        if enrollment != self._current or not _SHA.fullmatch(bundle_sha256):
            raise CleanupBlocked('foreign-test-preparation-ack')
        intent, intent_sha = _read(enrollment.directory / 'prepare-intent.json')
        if intent['enrollmentSha256'] != enrollment.sha256:
            raise CleanupBlocked('foreign-test-preparation')
        observed = []
        for row in intent['resources']:
            path = Path(row['path'])
            if row['kind'] == 'MEMBER_MANIFEST':
                st, sha = _observed_file(path)
                observed.append(dict(row, device=st.st_dev, inode=st.st_ino, sha256=sha))
            else:
                st = _directory(path)
                if row['kind'] == 'GENERATION_DIRECTORY' and _observed_file(path / 'bundle.json')[1] != bundle_sha256:
                    raise CleanupBlocked('test-preparation-bundle-mismatch')
                observed.append(dict(row, device=st.st_dev, inode=st.st_ino))
        _save(enrollment.directory / 'prepare-ack.json', {'schemaVersion': 1, 'intentSha256': intent_sha,
              'bundleSha256': bundle_sha256, 'resources': observed})

    def request_retirement(self, enrollment, outcome, bundle_sha256):
        self._require_active(enrollment)
        if outcome not in ('PASS', 'FAIL', 'CANCEL') or (
                bundle_sha256 is not None and not _SHA.fullmatch(bundle_sha256)):
            raise CleanupBlocked('invalid-test-retirement-request')
        # Terminal for creation even when writing the request or reconciliation fails.
        self._retiring = True
        _save(enrollment.retirement_request, {
            'schemaVersion': 1, 'generation': enrollment.generation,
            'enrollmentSha256': enrollment.sha256, 'outcome': outcome, 'bundleSha256': bundle_sha256,
        })
        return self._reconcile(enrollment, outcome)

    def _reconcile(self, enrollment, cause):
        self._require_held()
        state = self._maintenance.reconcile(enrollment, cause)
        self._require_held()
        if not isinstance(state, MaintenanceState) or state.enrollment_sha256 != enrollment.sha256:
            raise CleanupBlocked(f'{enrollment.generation}: unbound-cleanup-observation')
        if state.blocker is not None:
            reason = state.blocker if isinstance(state.blocker, str) and _REASON.fullmatch(state.blocker) else 'invalid-cleanup-blocker'
            raise CleanupBlocked(f'{enrollment.generation}: {reason}')
        if not isinstance(state.clearance_sha256, str) or not _SHA.fullmatch(state.clearance_sha256):
            raise CleanupBlocked(f'{enrollment.generation}: no-authoritative-cleanup-receipt')
        try:
            return self._reclaim_scratch(enrollment, state.clearance_sha256)
        except OSError as error:
            raise CleanupBlocked('test-scratch-clearance-incomplete') from error

    def _reclaim_scratch(self, enrollment, native_clearance):
        """Local UID only, after native clearance. Never traverse evidence, data or mounts.

        Persist a bounded inode inventory before unlink. A recovery pass compares the
        *remaining* entries to that original plan; a changed or additional entry blocks.
        A cleanup result describes observed absence, not a retroactive unlink receipt.
        """
        self._require_held()
        journal = enrollment.directory
        try:
            intent, intent_sha = _read(journal / 'artifact-intent.json')
        except FileNotFoundError:
            if any(os.path.lexists(journal / n) for n in ('artifact-ack.json', 'scratch-plan.json', 'scratch-clean.json')):
                raise CleanupBlocked('unbound-test-scratch-record')
            return native_clearance  # This mode never allocated an artifact tree.
        try:
            ack, ack_sha = _read(journal / 'artifact-ack.json')
        except FileNotFoundError as error:
            raise CleanupBlocked('uncertain-test-scratch-create') from error
        artifact = self.root.parent / ('p0v3-generation-' + enrollment.generation[2:])
        names = ('home', 'tmp')
        declared = [{'path': str(path), 'kind': 'RUN_DIRECTORY', 'disposition': disposition}
                    for path, disposition in [(artifact, 'EVIDENCE'), *((artifact / n, 'DISPOSABLE') for n in names)]]
        if (intent != {'schemaVersion': 1, 'enrollmentSha256': enrollment.sha256, 'resources': declared} or
                ack.get('schemaVersion') != 1 or ack.get('intentSha256') != intent_sha or
                not isinstance(ack.get('resources'), list) or len(ack['resources']) != len(declared)):
            raise CleanupBlocked('unbound-test-scratch-record')
        ids = []
        for row, expected in zip(ack['resources'], declared):
            if (not isinstance(row, dict) or set(row) != set(expected) | {'device', 'inode'} or
                    any(row[k] != v for k, v in expected.items()) or
                    any(type(row[k]) is not int or row[k] < 0 for k in ('device', 'inode'))):
                raise CleanupBlocked('unbound-test-scratch-directory')
            ids.append((row['device'], row['inode']))
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        def mount(fd):
            for line in Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines():
                if line.startswith('mnt_id:'):
                    return int(line.split()[1])
            raise CleanupBlocked('unobservable-test-scratch-mount')

        parent = os.open(artifact.parent, flags)
        try:
            outer_mount = mount(parent)
            fd = os.open(artifact.name, flags, dir_fd=parent)
        finally:
            os.close(parent)
        try:
            art = os.fstat(fd)
            if ((art.st_dev, art.st_ino) != ids[0] or art.st_uid != os.getuid() or art.st_mode & 0o077 or
                    mount(fd) != outer_mount):
                raise CleanupBlocked('changed-test-artifact-directory')
            binding = {'schemaVersion': 1, 'enrollmentSha256': enrollment.sha256, 'artifactAckSha256': ack_sha,
                       'nativeClearanceSha256': native_clearance}
            limit = 1024 * 1024
            try:
                plan, plan_sha = _read(journal / 'scratch-plan.json', limit)
            except FileNotFoundError:
                plan = None
            if plan is not None and (set(plan) != set(binding) | {'entries'} or
                                     any(plan[k] != v for k, v in binding.items()) or not isinstance(plan['entries'], dict)):
                raise CleanupBlocked('changed-test-scratch-plan')
            # All paths used for filesystem operations come from readdir below the two
            # pinned roots, never from stored strings or the caller. Directories have no
            # ctime pin because unlinking a child changes their ctime during recovery.
            def walk(expected=None, remove=False):
                observed = {}
                def visit(pfd, name, key, depth):
                    if depth > 24 or len(observed) >= 1024:
                        raise CleanupBlocked('test-scratch-inventory-exceeds-bound')
                    s = os.stat(name, follow_symlinks=False, dir_fd=pfd)
                    directory = stat.S_ISDIR(s.st_mode)
                    if (s.st_dev != art.st_dev or s.st_uid != os.getuid() or
                            not (directory or (stat.S_ISREG(s.st_mode) or stat.S_ISLNK(s.st_mode)) and s.st_nlink == 1)):
                        raise CleanupBlocked('unsupported-or-foreign-test-scratch-entry')
                    token = [s.st_dev, s.st_ino, s.st_mode, 0 if directory else s.st_ctime_ns]
                    if expected is not None and expected.get(key) != token:
                        raise CleanupBlocked('changed-test-scratch-entry')
                    observed[key] = token
                    if directory:
                        child = os.open(name, flags, dir_fd=pfd)
                        try:
                            if mount(child) != outer_mount or not os.path.samestat(s, os.fstat(child)):
                                raise CleanupBlocked('changed-test-scratch-mount')
                            with os.scandir(child) as items:
                                for item in items:
                                    visit(child, item.name, key + '/' + item.name, depth + 1)
                        finally:
                            os.close(child)
                    if remove:
                        now = os.stat(name, follow_symlinks=False, dir_fd=pfd)
                        if not os.path.samestat(now, s) or (not directory and now.st_ctime_ns != s.st_ctime_ns):
                            raise CleanupBlocked('changed-test-scratch-entry')
                        (os.rmdir if directory else os.unlink)(name, dir_fd=pfd)
                for name, identity in zip(names, ids[1:]):
                    try:
                        original = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if not stat.S_ISDIR(original.st_mode) or (original.st_dev, original.st_ino) != identity:
                        raise CleanupBlocked('changed-test-scratch-root')
                    visit(fd, name, name, 0)
                return observed
            # Already-closed runs are observations only, never issue new unlinks.
            try:
                clean, clean_sha = _read(journal / 'scratch-clean.json')
            except FileNotFoundError:
                clean = None
            if clean is not None:
                if plan is None or clean != dict(binding, planSha256=plan_sha, state='ABSENT') or walk({}):
                    raise CleanupBlocked('changed-test-scratch-clearance')
                return clean_sha
            rows = walk(None if plan is None else plan['entries'])
            if plan is None:
                plan_sha = _save(journal / 'scratch-plan.json', dict(binding, entries=rows), limit)
            walk(rows, remove=True)
            os.fsync(fd)
            if walk({}):
                raise CleanupBlocked('test-scratch-remains')
            return _save(journal / 'scratch-clean.json', dict(binding, planSha256=plan_sha, state='ABSENT'))
        finally:
            os.close(fd)

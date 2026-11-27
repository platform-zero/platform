"""Fixed per-case native request spool. Never transports the suite socket or capability.

Adapters pass an existing family-specific typed request object; the owner independently
validates that action against the sealed case and executes it on its retained lock thread.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

FAMILIES = frozenset(('OBSERVABILITY', 'OPENSEARCH', 'CROWDSEC', 'QBITTORRENT',
    'OFFICE_CALLBACK', 'RSS', 'PROVIDER', 'BACKUP', 'MANAGED', 'IDENTITY', 'MASTODON', 'MATRIX'))
MAX_BYTES = 65536


def _canonical(value):
    raw = json.dumps(value, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')
    if not 1 <= len(raw) <= MAX_BYTES:
        raise ValueError('Oversized native case request')
    return raw


def _identity(item):
    return item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_nlink, item.st_size


def _sealed(path, marker=False):
    path = Path(path)
    before = path.lstat()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        item = os.fstat(fd)
        if not (stat.S_ISREG(item.st_mode) and stat.S_IMODE(item.st_mode) == 0o600
                and item.st_uid == os.getuid() and item.st_nlink == 1
                and (item.st_size == 0 if marker else 1 <= item.st_size <= MAX_BYTES)
                and _identity(before) == _identity(item)):
            raise ValueError('Unowned native case record')
        raw = os.read(fd, MAX_BYTES + 1)
        if len(raw) != item.st_size or _identity(os.fstat(fd)) != _identity(item) or \
                _identity(path.lstat()) != _identity(item):
            raise ValueError('Changed native case record')
        return raw
    finally:
        os.close(fd)


def _load(path):
    raw = _sealed(path)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result: raise ValueError('Duplicate native case field')
            result[key] = value
        return result
    value = json.loads(raw.decode('utf-8', 'strict'), object_pairs_hook=unique)
    if not isinstance(value, dict) or _canonical(value) != raw:
        raise ValueError('Noncanonical native case result')
    return value


def _proof(root, pin, name):
    relative = 'owner-proofs/' + name + '.json'
    directory = (root / 'owner-proofs').lstat()
    if not (stat.S_ISDIR(directory.st_mode) and stat.S_IMODE(directory.st_mode) == 0o700
            and directory.st_uid == os.getuid() and (root / 'owner-proofs').resolve() == root / 'owner-proofs'):
        raise ValueError('Unowned gate-only proof directory')
    if not isinstance(pin, dict) or set(pin) != {'path', 'sha256'} or pin['path'] != relative or \
            not isinstance(pin['sha256'], str) or re.fullmatch('[a-f0-9]{64}', pin['sha256']) is None or \
            hashlib.sha256(_sealed(root / relative)).hexdigest() != pin['sha256']:
        raise ValueError('Changed original owner proof')
    return root / relative


def _sync_directory(path):
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(directory)
    finally: os.close(directory)


def _save(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    _sync_directory(path.parent)
    marker = path.with_suffix('.ready')
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try: os.fsync(fd)
    finally: os.close(fd)
    _sync_directory(path.parent)


class NativeCaseControl:
    def __init__(self, root, invocation_id, timeout_seconds=120):
        self.root = Path(root)
        self.invocation_id = invocation_id
        if not (self.root == self.root.resolve() and self.root.is_absolute()
                and stat.S_IMODE(self.root.stat().st_mode) == 0o700
                and self.root.stat().st_uid == os.getuid()
                and re.fullmatch(r'case-[a-f0-9-]{36}', invocation_id)
                and type(timeout_seconds) is int and 1 <= timeout_seconds <= 1800):
            raise ValueError('Foreign native case')
        self.request_dir = self.root / 'control-requests'
        self.result_dir = self.root / 'control-results'
        for directory in (self.request_dir, self.result_dir):
            info = directory.lstat()
            if not (stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
                    and info.st_uid == os.getuid() and directory == directory.resolve()):
                raise ValueError('Unowned native spool')
        # Sealed immutable context cannot contain post-start CID/bridge proofs. The owner
        # publishes them only AFTER start/bridge in this separate original-case gate.
        self.gate = _load(self.root / 'qualification-case-gate.json')
        intent_raw = _sealed(self.root / 'intent.json')
        context_raw = _sealed(self.root / 'context.json')
        intent = _load(self.root / 'intent.json')
        context = _load(self.root / 'context.json')
        if set(self.gate) != {'schemaVersion', 'invocationId', 'mode', 'caseIntentSha256',
                             'contextSha256', 'client', 'ingress', 'sourceStopped', 'privateReadiness'} or \
                self.gate['schemaVersion'] != 2 or self.gate['invocationId'] != invocation_id or \
                intent.get('invocationId') != invocation_id or \
                self.gate['caseIntentSha256'] != hashlib.sha256(intent_raw).hexdigest() or \
                self.gate['contextSha256'] != hashlib.sha256(context_raw).hexdigest() or \
                self.gate['mode'] not in ('HOST_NATIVE', 'HOST_NATIVE_WITH_DENIAL_PROBE', 'QCLIENT_RUNNER') or \
                (self.gate['mode'] == 'HOST_NATIVE' and self.gate['client'] is not None) or \
                (self.gate['mode'] != 'HOST_NATIVE' and not isinstance(self.gate['client'], dict)) or \
                (intent.get('binding', {}).get('phase') == 'RESTORE') != (self.gate['sourceStopped'] is not None):
            raise ValueError('Unbound post-start case gate')
        if timeout_seconds > 300 and not (self.gate['mode'] == 'QCLIENT_RUNNER' and
                intent.get('serviceId') in ('element', 'synapse', 'matrix-authentication-service', 'livekit') and
                intent.get('surface') == 'ANDROID' and intent.get('variant') in ('API34', 'API36')):
            raise ValueError('Long native deadline is reserved for Matrix Android QClient')
        for field, name in (('ingress', 'ingress-intent'), ('sourceStopped', 'source-stopped'),
                            ('privateReadiness', 'private-readiness')):
            pin = self.gate[field]
            if pin is not None: _proof(self.root, pin, name)
        self.ingress = self.gate['ingress']
        self.source_stopped = self.gate['sourceStopped']
        self.private_readiness = self.gate['privateReadiness']
        self.sequence = 1
        self.deadline = time.monotonic() + timeout_seconds
        self.poisoned = False

    def call(self, family, typed_request):
        if self.poisoned or family not in FAMILIES or not isinstance(typed_request, dict) or not typed_request:
            raise ValueError('Unadmitted native family or prior uncertain effect')
        if time.monotonic() >= self.deadline:
            self.poisoned = True
            raise TimeoutError('Native case deadline elapsed before request; no effect')
        sequence = self.sequence
        filename = '%08d.json' % sequence
        request = {'schemaVersion': 1, 'invocationId': self.invocation_id,
                   'sequence': sequence, 'family': family, 'request': typed_request}
        raw = _canonical(request)
        original_sha = hashlib.sha256(raw).hexdigest()
        self.poisoned = True  # A failed write/ack must never be retried with this sequence.
        if time.monotonic() >= self.deadline:
            raise TimeoutError('Native case deadline elapsed before write; no effect')
        _save(self.request_dir / filename, raw)
        result_path = self.result_dir / filename
        result_marker = result_path.with_suffix('.ready')
        while time.monotonic() < self.deadline:
            if result_marker.exists():
                _sealed(result_marker, marker=True)
                result = _load(result_path)
                if set(result) != {'schemaVersion', 'invocationId', 'sequence', 'family',
                                   'requestSha256', 'result'} or result['schemaVersion'] != 1 or \
                        result['invocationId'] != self.invocation_id or result['sequence'] != sequence or \
                        result['family'] != family or result['requestSha256'] != original_sha or \
                        not isinstance(result['result'], dict) or not result['result']:
                    raise ValueError('Foreign native case acknowledgement')
                self.sequence += 1
                self.poisoned = False
                return result['result']
            time.sleep(.05)
        raise TimeoutError('Native case effect uncertain; no replay')

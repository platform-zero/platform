#!/usr/bin/python3
"""A08 bounded private inputs, original-hostname TLS, and pre-run typed recovery proof.

Not a generic success adapter. Consumers MUST perform their own native/UI workflow,
read original IDs and bytes, and prove actual authorization denial. This helper never
asserts completion or source resumption; COORD issues a separate post-run receipt.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
from urllib.parse import urlsplit


class A08Refused(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise A08Refused(reason)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(isinstance(key, str) and key not in result, 'Duplicate or foreign private JSON field')
        result[key] = value
    return result


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                       allow_nan=False) + '\n').encode('utf-8')


def private(path, maximum=1048576):
    file = Path(path)
    require(file.is_absolute() and file.parent.resolve() == file.parent, 'Private input path changed')
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
                info.st_uid == os.getuid() and info.st_nlink == 1 and 0 < info.st_size <= maximum,
                'Unprotected or oversized private input')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(maximum + 1)
        require(len(data) == info.st_size, 'Private input changed while reading')
        return data
    finally:
        os.close(fd)


def read_json(path, maximum=1048576):
    return json.loads(private(path, maximum), object_pairs_hook=unique)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def original_sha(oracle):
    return sha(encoded(oracle))


def artifact(root, name, data):
    directory = Path(root)
    require(directory.is_absolute() and directory.resolve() == directory and directory.is_dir() and
            directory.stat().st_uid == os.getuid() and stat.S_IMODE(directory.stat().st_mode) == 0o700,
            'Unowned evidence directory')
    require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{1,99}', name) and
            isinstance(data, bytes) and len(data) <= 4 * 1024 * 1024, 'Invalid evidence payload')
    fd = os.open(directory / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(data); stream.flush(); os.fsync(stream.fileno())
    finally:
        os.close(fd)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return sha(data)


RECEIPT_KEYS = frozenset({'schemaVersion', 'serviceId', 'variant', 'sourceGeneration',
    'targetGeneration', 'snapshotId', 'sourceHeldProofSha256', 'importProofSha256',
    'isolationProofSha256', 'privateRunningProofSha256', 'readinessProofSha256',
    'sourceOracleSha256', 'effectiveCredentialRevisionHeadSha256', 'nativeInitializerResults'})
DIGESTS = frozenset({'sourceHeldProofSha256', 'importProofSha256', 'isolationProofSha256',
    'privateRunningProofSha256', 'readinessProofSha256', 'sourceOracleSha256',
    'effectiveCredentialRevisionHeadSha256'})


def startup(request, original_oracle, initializer_ids):
    """Verify COORD's immutable *pre-run* import/source-held proof, not final completion.

    The controller must derive every proof digest from an actual durable typed receipt.
    Oracle binding uses EXACT executor-selected file bytes, never cross-language JSON
    reserialization. A caller boolean or health URL cannot supply typed evidence.
    """
    invocation = request['invocation']; context = request['context']
    require(invocation['binding']['phase'] == 'RESTORE' and isinstance(original_oracle, dict),
            'Pre-run proof is valid only for an original-state restore')
    receipt_bytes = private(context['restoreStartupReceiptFile'])
    require(re.fullmatch(r'[a-f0-9]{64}', context['restoreStartupReceiptSha256']) and
            sha(receipt_bytes) == context['restoreStartupReceiptSha256'], 'Unbound startup receipt bytes')
    receipt = json.loads(receipt_bytes, object_pairs_hook=unique)
    original_bytes = private(context['sourceOracleFile'])
    require(json.loads(original_bytes, object_pairs_hook=unique) == original_oracle and
            re.fullmatch(r'[a-f0-9]{64}', context['sourceOracleFileSha256']) and
            sha(original_bytes) == context['sourceOracleFileSha256'],
            'Executor-selected original oracle file bytes or JSON changed')
    require(set(receipt) == RECEIPT_KEYS and receipt['schemaVersion'] == 1 and
            receipt['serviceId'] == invocation['serviceId'] and
            receipt['variant'] == invocation['variant'] and
            receipt['sourceGeneration'] != receipt['targetGeneration'] == invocation['binding']['generationId'] and
            isinstance(receipt['snapshotId'], str) and len(receipt['snapshotId']) >= 8 and
            receipt['sourceOracleSha256'] == sha(original_bytes),
            'Startup receipt not bound to original oracle FILE bytes and generation')
    require(all(isinstance(receipt[key], str) and re.fullmatch('[a-f0-9]{64}', receipt[key])
                for key in DIGESTS), 'Source-held/import/isolated/readiness/revision proof missing')
    require(receipt['effectiveCredentialRevisionHeadSha256'] ==
            context['effectiveCredentialRevisionHeadSha256'], 'Restored credential revision was not adopted')
    results = receipt['nativeInitializerResults']
    require(isinstance(results, dict) and set(results) == set(initializer_ids) and
            all(value == 'absent-from-restored-process-graph' for value in results.values()),
            'Original-state initializer was scheduled or absence was not observed')
    return receipt


def browser_args(context, origin, phase):
    parsed = urlsplit(origin)
    require(parsed.scheme == 'https' and parsed.hostname in {
        'files.datamancy.net', 'office.datamancy.net', 'work.datamancy.net',
        'notebooks.datamancy.net'} and parsed.port is None and parsed.path == '/' and
        not parsed.username and not parsed.password and not parsed.query and not parsed.fragment,
        'Unapproved browser origin')
    browser = Path(context['browserExecutable'])
    require(browser.is_absolute() and browser.resolve() == browser and browser.is_file() and
            re.fullmatch('[a-f0-9]{64}', context['browserSha256']), 'Browser binary not pinned')
    digest = hashlib.sha256()
    with browser.open('rb') as stream:
        for chunk in iter(lambda: stream.read(65536), b''):
            digest.update(chunk)
    require(digest.hexdigest() == context['browserSha256'], 'Browser bytes changed')
    args = ['--no-proxy-server', '--disable-extensions']
    if phase == 'RESTORE':
        bridge = context['bridge']
        require(bridge['originalHost'] == parsed.hostname and bridge['port'] == 443 and
                re.fullmatch(r'[a-f0-9]{64}', bridge['isolationProofSha256']) and
                bridge['isolationProofSha256'] == context['targetIsolationProofSha256'],
                'Original hostname bridge is not isolated and generation-bound')
        address = ipaddress.ip_address(bridge['address'])
        require(address.version == 4 and address.is_private and not address.is_multicast and
                not address.is_unspecified, 'Browser bridge is not a confined private address')
        mappings = {parsed.hostname: str(address)}
        for other, endpoint in context.get('bridges', {}).items():
            require(other in {'files.datamancy.net', 'office.datamancy.net',
                               'files-native.datamancy.net'} and
                    (other != 'files-native.datamancy.net' or
                     context.get('filesNativeOrigin') == 'https://files-native.datamancy.net/' and
                     re.fullmatch(r'[a-f0-9]{64}', context.get('nativeFilesLeafSha256', ''))) and
                    endpoint['originalHost'] == other and endpoint['port'] == 443 and
                    endpoint['isolationProofSha256'] == context['targetIsolationProofSha256'],
                    'Foreign secondary Office/Seafile bridge')
            other_address = ipaddress.ip_address(endpoint['address'])
            require(other_address.version == 4 and other_address.is_private and
                    not other_address.is_unspecified, 'Secondary app-to-app bridge not private')
            mappings[other] = str(other_address)
        args.append('--host-resolver-rules=' + ', '.join('MAP ' + host + ' ' + value
            for host, value in sorted(mappings.items())) + ', EXCLUDE localhost')
    else:
        require(phase == 'INSTALL' and 'bridge' not in context, 'Foreign install bridge')
    return str(browser), args


def restrict_browser(page, hostnames, allow_local=False):
    require(isinstance(hostnames, (set, frozenset)) and hostnames and
            all(host in {'files.datamancy.net', 'office.datamancy.net', 'work.datamancy.net',
                         'notebooks.datamancy.net'} for host in hostnames), 'Foreign browser host policy')
    def policy(route):
        parsed = urlsplit(route.request.url)
        if (parsed.scheme == 'https' and parsed.hostname in hostnames and parsed.port is None and
            parsed.username is None and parsed.password is None) or (
            allow_local and parsed.scheme in {'blob', 'data'} and
            (parsed.scheme != 'blob' or parsed.hostname in hostnames)):
            route.continue_()
        else:
            route.abort()
    page.route('**/*', policy)


class _PinnedConnection(http.client.HTTPSConnection):
    def __init__(self, hostname, port, context, address=None):
        super().__init__(hostname, port=port, timeout=20, context=context)
        self._address = address

    def connect(self):
        # Even a private bridge retains the original public hostname for certificate/SNI.
        remote = self._address or self.host
        raw = socket.create_connection((remote, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class ScopedHttps:
    """Strict TLS native HTTP with no proxy, redirects, retries, secret logging or DNS takeover."""
    def __init__(self, context, hostname, phase):
        require(hostname in {'files.datamancy.net', 'office.datamancy.net',
                'work.datamancy.net', 'notebooks.datamancy.net'}, 'Native origin not approved')
        ca = private(context['caFile'], 65536).decode('ascii')
        tls = ssl.create_default_context(cadata=ca)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.hostname, self.tls = hostname, tls
        self.address = None
        if phase == 'RESTORE':
            bridge = context['bridge']
            require(bridge['originalHost'] == hostname and bridge['port'] == 443 and
                    bridge['isolationProofSha256'] == context['targetIsolationProofSha256'],
                    'Native restored origin does not use the restricted original-hostname bridge')
            address = ipaddress.ip_address(bridge['address'])
            require(address.version == 4 and address.is_private and not address.is_unspecified,
                    'Native bridge not generation-local')
            self.address = str(address)
        else:
            require(phase == 'INSTALL' and 'bridge' not in context, 'Foreign native bridge')

    def request(self, method, path, body=None, headers=None):
        require(method in {'GET', 'HEAD', 'POST', 'PUT', 'DELETE'} and isinstance(path, str) and
                path.startswith('/') and not path.startswith('//') and len(path) <= 4096 and
                not any(ord(char) < 33 or ord(char) == 127 or char == '\\' for char in path),
                'Unsafe native HTTP operation')
        require(body is None or isinstance(body, bytes) and len(body) <= 1024 * 1024,
                'Native body exceeds bounded budget')
        supplied = headers or {}
        require(all(isinstance(k, str) and isinstance(v, str) and '\r' not in k + v and '\n' not in k + v
                    and k.lower() not in {'host', 'connection', 'transfer-encoding', 'content-length'}
                    for k, v in supplied.items()), 'Native headers unsafe')
        client = _PinnedConnection(self.hostname, 443, self.tls, self.address)
        try:
            client.request(method, path, body=body, headers={'Host': self.hostname,
                'Connection': 'close', 'Cache-Control': 'no-store', **supplied})
            response = client.getresponse()
            data = response.read(1048577)
            require(len(data) <= 1048576, 'Oversized native HTTP response')
            # Preserve repeated Set-Cookie headers; collapsing into a dict silently
            # discards Hub's XSRF/session identity and is an authentication bypass risk.
            return response.status, data, tuple(response.getheaders())
        finally:
            client.close()

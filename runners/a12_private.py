#!/usr/bin/python3
"""Fixed A12 original-state client transport and evidence, never a generic health adapter.

Source-only. The controller creates an immutable, protected pre-run RESTORE receipt
from source-held/import/private-running/isolated native results. Final source resume
is a DIFFERENT later receipt and cannot be inferred from this function.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import base64
import hashlib
import http.client
import importlib.util
import ipaddress
import struct
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import time
import subprocess
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

HOSTS = {'homeassistant': 'home.datamancy.net', 'jellyfin': 'media.datamancy.net',
         'qbittorrent': 'torrents.datamancy.net', 'searxng': 'search.datamancy.net'}
DIGEST = re.compile(r'[a-f0-9]{64}\Z')
RESTORE = frozenset({'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'})
QCLIENT = frozenset({'invocationId','requestSha256','nativeContainerId','policySha256',
    'generationId','caseIntentSha256','nativePid','nativeNetnsInode','imageId',
    'imageManifestSha256','originalHost','originalCaSha256','originalLeafSha256',
    'scopedCaddyIp','nativeNftReadbackSha256'})
RECEIPT = frozenset({'schemaVersion', 'serviceId', 'variant', 'sourceGeneration', 'targetGeneration',
    'snapshotId', 'sourceHeldProofSha256', 'importProofSha256', 'isolationProofSha256',
    'privateRunningProofSha256', 'readinessProofSha256', 'sourceOracleSha256',
    'effectiveCredentialRevisionHeadSha256', 'nativeInitializerResults'})

class Refused(ValueError): pass

def require(ok, message):
    if not ok: raise Refused(message)

def sha(data): return hashlib.sha256(data).hexdigest()

def unique(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'Duplicate protected evidence field')
        value[key] = item
    return value

def protected(path, maximum=1048576):
    path = Path(path)
    require(path.is_absolute() and path.parent.resolve() == path.parent,
        'Protected evidence parent changed')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
            info.st_uid == os.getuid() and info.st_nlink == 1 and 0 < info.st_size <= maximum,
            'Unowned, linked or unbounded original-state evidence')
        with os.fdopen(fd, 'rb', closefd=False) as reader:
            data = reader.read(maximum + 1)
        require(len(data) == info.st_size, 'Protected input changed while reading')
        return data
    finally: os.close(fd)

def decoded(path, maximum=1048576):
    return json.loads(protected(path, maximum), object_pairs_hook=unique)

def case_bytes(root, name, data):
    root = Path(root)
    require(root == Path('/case') and root.is_dir() and
        stat.S_IMODE(root.stat().st_mode) == 0o700 and root.stat().st_uid == os.getuid() and
        isinstance(data,bytes) and 0 < len(data) <= 1048576 and
        re.fullmatch(r'(?:nq|cnq|qp)-[a-f0-9]{12}-(?:request|body)\.json',name),
        'Foreign or oversized immutable native request/body')
    fd = os.open(root/name, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd,'wb',closefd=False) as writer:
            writer.write(data); writer.flush(); os.fsync(writer.fileno())
    finally: os.close(fd)
    directory = os.open(root,os.O_DIRECTORY|os.O_RDONLY)
    try: os.fsync(directory)
    finally: os.close(directory)
    return sha(data)

def evidence(root, name, value):
    root = Path(root)
    require(root.is_absolute() and root.resolve() == root and root.is_dir() and
        root.stat().st_uid == os.getuid() and stat.S_IMODE(root.stat().st_mode) == 0o700 and
        re.fullmatch(r'[a-z][a-z0-9-]{1,63}\.json', name), 'Foreign result artifact')
    data = (json.dumps(value, separators=(',', ':'), sort_keys=True, allow_nan=False) + '\n').encode()
    require(len(data) in range(2, 1048577), 'Oversized evidence')
    fd = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as writer:
            writer.write(data); writer.flush(); os.fsync(writer.fileno())
    finally: os.close(fd)
    directory = os.open(root, os.O_DIRECTORY | os.O_RDONLY)
    try: os.fsync(directory)
    finally: os.close(directory)
    return sha(data)

def complete(request, oracle, proof, kind):
    invocation = request['invocation']
    expected = set(invocation['requiredAssertions'])
    native = {
        'homeassistant-native': {'authorization-denial', 'notification-delivery', 'virtual-automation'},
        'jellyfin-native': {'authorization-denial', 'media-authorization', 'synthetic-stream'},
        'qbittorrent-native': {'authorization-denial', 'private-torrent-transfer', 'public-swarm-disabled', 'session-history'},
        'crowdsec-native': {'authorization-denial', 'decision-expiry', 'decision-revocation', 'synthetic-detection'},
        'searxng-native': {'authorization-denial', 'public-engines-disabled', 'synthetic-search'},
        'opensearch-native': {'authorization-denial', 'historical-results', 'index-authorization', 'index-query'},
    }
    actual = (native[kind] if kind in native
        else {'browser-workflow', 'browser-authorization-denial'} if kind.endswith('-browser')
        else {'client-login', 'client-workflow', 'client-authorization-denial'} if kind.endswith('-android')
        else set())
    if invocation['binding']['phase'] == 'RESTORE': actual |= RESTORE
    require(expected == actual and oracle is not None and isinstance(oracle, dict) and
        all(value is not None for value in oracle.values()), 'Required target-specific journey or original oracle missing')
    name = kind + '-proof.json'
    digest = evidence(request['artifactDirectory'], name, proof)
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
        'assertions': {key: True for key in sorted(expected)}, 'artifacts': {name: digest}}

def cli(handler):
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        result = handler(decoded(args.request))
        evidence(Path(args.result).parent, Path(args.result).name, result)
    except Exception:
        raise SystemExit('Original A12 operation uncertain or authorization/isolation proof failed; no replay') from None

def case_host(request, service=None):
    from portable_site import selected_host
    service = service if service is not None else request['invocation'].get('serviceId')
    require(service in HOSTS, 'Unapproved A12 service')
    historical = HOSTS[service]
    return selected_host(request, historical.split('.')[0], historical)


def qclient_gate(request, host):
    """Actual A13 post-policy gate, not a case-authored digest or health response."""
    invocation = request['invocation']; context = request['context']
    root = Path(request['artifactDirectory'])
    require(root == Path('/case') and host == case_host(request) and
        os.environ.get('P0V3_QCLIENT_INVOCATION_ID') == invocation['invocationId'] and
        DIGEST.fullmatch(os.environ.get('P0V3_QCLIENT_GATE_SHA256', '')) and
        DIGEST.fullmatch(os.environ.get('P0V3_QCLIENT_CONTAINER_ID', '')),
        'A12 may only run inside an actually admitted, fixed QClient')
    bytes_ = protected(root / 'qualification-client-gate.json', 65536)
    intent = protected(root / 'intent.json', 65536)
    require(sha(bytes_) == os.environ['P0V3_QCLIENT_GATE_SHA256'],
        'Externally anchored QClient gate bytes changed')
    gate = json.loads(bytes_, object_pairs_hook=unique)
    require(set(gate) == QCLIENT and gate['invocationId'] == invocation['invocationId'] and
        gate['generationId'] == invocation['binding']['generationId'] and
        gate['caseIntentSha256'] == sha(intent) and
        gate['nativeContainerId'] == os.environ['P0V3_QCLIENT_CONTAINER_ID'] and
        gate['nativePid'] > 1 and gate['nativeNetnsInode'] > 1 and
        gate['nativeNetnsInode'] == os.stat('/proc/self/ns/net').st_ino and
        gate['originalHost'] == host and gate['originalCaSha256'] == sha(protected(context['caFile'],65536)) and
        gate['originalLeafSha256'] == context['sourceLeafSha256'] and
        gate['scopedCaddyIp'] == context['qualifiedClientCaddyIp'] and
        all(DIGEST.fullmatch(gate[key]) for key in ('requestSha256','nativeContainerId',
            'policySha256','caseIntentSha256','imageId','nativeNftReadbackSha256',
            'originalCaSha256','originalLeafSha256')) and
        re.fullmatch('sha256:[a-f0-9]{64}',gate['imageManifestSha256']) and
        ipaddress.ip_address(gate['scopedCaddyIp']).version == 4 and
        ipaddress.ip_address(gate['scopedCaddyIp']).is_private and
        not ipaddress.ip_address(gate['scopedCaddyIp']).is_loopback,
        'A12 actual client image, original SNI/CA/leaf, nft and native namespace mismatch')
    return gate

def android_gate(request, host):
    parent = qclient_gate(request, host)
    require(request['invocation']['surface'] == 'ANDROID' and
        DIGEST.fullmatch(os.environ.get('P0V3_QGUEST_GATE_SHA256', '')),
        'Android emulator was not independently adopted by host gate')
    gate_bytes = protected(Path(request['artifactDirectory']) / 'qualification-guest-gate.json', 65536)
    require(sha(gate_bytes) == os.environ['P0V3_QGUEST_GATE_SHA256'],
        'Actual adopted Android guest changed before credential input')
    gate = json.loads(gate_bytes, object_pairs_hook=unique)
    require(set(gate) == {'invocationId','containerId','ownerBridgeSha256','generationId',
        'nativeContainerPid','nativeContainerNetnsInode','ownerEmulatorHostPid',
        'ownerEmulatorHostNetnsInode','originalHost','originalCaSha256',
        'originalLeafSha256','nftPolicySha256','nativeNftReadbackSha256'} and
        gate['invocationId'] == request['invocation']['invocationId'] and
        gate['generationId'] == parent['generationId'] and
        gate['containerId'] == parent['nativeContainerId'] and
        gate['nativeContainerPid'] == parent['nativePid'] and
        gate['nativeContainerNetnsInode'] == parent['nativeNetnsInode'] and
        gate['ownerEmulatorHostPid'] > 1 and
        gate['ownerEmulatorHostNetnsInode'] == parent['nativeNetnsInode'] and
        gate['ownerEmulatorHostNetnsInode'] == os.stat('/proc/self/ns/net').st_ino and
        gate['originalHost'] == host and
        gate['originalCaSha256'] == parent['originalCaSha256'] and
        gate['originalLeafSha256'] == parent['originalLeafSha256'] and
        gate['nativeNftReadbackSha256'] == parent['nativeNftReadbackSha256'] and
        DIGEST.fullmatch(gate['ownerBridgeSha256']) and
        DIGEST.fullmatch(gate['nftPolicySha256']),
        'Adopted real Android PID/netns/bridge/CA/leaf/nft differs from native parent')
    return gate

def host_native_gate(request, service):
    """Distinct host-native admission. Never weaken public QClient or claim a CLI result.

    The fixed actor independently reopens the controller's post-intent protected
    claim and checks the native target under locks. A case context is not authority.
    """
    root = Path(request['artifactDirectory']); invocation = request['invocation']
    require(service in ('crowdsec','opensearch') and invocation['serviceId'] == service and
        invocation['variant'] == 'NATIVE' and invocation['surface'] == 'HEADLESS' and
        os.environ.get('P0V3_CASE_ARTIFACT_DIR') == str(root) and root != Path('/case') and
        root.is_absolute() and root.resolve() == root and root.is_dir() and
        root.stat().st_uid == os.getuid() and stat.S_IMODE(root.stat().st_mode) == 0o700 and
        DIGEST.fullmatch(os.environ.get('P0V3_NATIVE_CASE_CLAIM_SHA256','')),
        'No owned host-native case, protected post-intent claim or exact native runner')
    intent = protected(root/'intent.json',65536)
    context = protected(root/'context.json',4194304)
    require(json.loads(context, object_pairs_hook=unique) == request['context'] and
        json.loads(intent, object_pairs_hook=unique)['invocationId'] == invocation['invocationId'], 
        'Original host-native case intent/context changed before native operation')
    return root

def host_native_request(request, operation, wire):
    """WRITE-ONCE generation outbox, not a QClient /case mount or broker request.

    Fixed platform CLI registration and execution belong to COORD/A13. This helper
    never executes an invented command or treats a caller's response as a result.
    """
    service = request['invocation']['serviceId']
    host_native_gate(request,service)
    prefix = 'cnq' if service == 'crowdsec' else 'nq'
    require(re.fullmatch(prefix+r'-[a-f0-9]{12}',operation), 'Foreign native action')
    generation = request['invocation']['binding']['generationId']
    invocation = request['invocation']['invocationId']
    outbox = Path(request['context']['generationRoot'])/'native-qualification'/invocation
    require(outbox.is_absolute() and outbox.resolve() == outbox and
        outbox.parent.name == 'native-qualification' and outbox.name == invocation and
        outbox.parent.parent.name == generation and outbox.is_dir() and
        outbox.stat().st_uid == os.getuid() and stat.S_IMODE(outbox.stat().st_mode) == 0o700,
        'No exact original generation-private host actor outbox')
    raw=(json.dumps(wire,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n').encode()
    return outbox, outbox/(operation+'.request.json'), case_bytes_native(outbox,operation+'.request.json',raw), raw

def case_bytes_native(root,name,data):
    require(re.fullmatch(r'(?:cnq|nq)-[a-f0-9]{12}\.request\.json',name) and
        isinstance(data,bytes) and len(data) in range(2,65537), 'Foreign native action bytes')
    fd=os.open(Path(root)/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'wb',closefd=False) as writer:
            writer.write(data);writer.flush();os.fsync(writer.fileno())
    finally:os.close(fd)
    directory=os.open(root,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(directory)
    finally:os.close(directory)
    return sha(data)

def wait_broker(request, operation, service):
    """Host-only fixed actor response. COORD must ALSO verify host durable outbox at final completion.

    A case-authored response is NEVER itself isolation or source-resume proof.
    A QClient cannot mount generation root or invoke host Podman/CLI; no retries.
    """
    root = Path(request['artifactDirectory']); invocation = request['invocation']
    require(root == Path('/case') and service in ('qbittorrent','crowdsec','opensearch') and
        re.fullmatch(r'(qp|cnq|nq)-[a-f0-9]{12}', operation), 'Foreign fixed host-broker capability')
    body = protected(root / (operation + '-request.json'), 65536)
    claim = os.environ.get('P0V3_NATIVE_CASE_CLAIM_SHA256', '')
    require(DIGEST.fullmatch(claim), 'No actual post-intent generation-private case authority admitted')
    deadline = time.monotonic() + 120
    result_path = root / (operation + '-result.json')
    while time.monotonic() < deadline:
        if result_path.exists():
            result = decoded(result_path,65536)
            require(result['operation'] == operation and
                result['invocationId'] == invocation['invocationId'] and
                result['caseClaimSha256'] == claim and
                result['requestSha256'] == sha(body) and
                DIGEST.fullmatch(result['targetContainerId']) and
                result['targetPid'] > 1 and result['targetNetnsInode'] > 1,
                'Host actor result not original case/CID/PID/netns/outbox bound')
            if service == 'opensearch':
                require(set(result) == {'operation','invocationId','caseClaimSha256',
                    'targetFingerprint','targetContainerId','targetPid','targetNetnsInode',
                    'clientPid','requestSha256','role','action','status','serverLeafSha256',
                    'originalDocumentSha256','responseFile','responseSha256'} and
                    result['responseFile'] == request['context']['generationRoot'].rstrip('/') +
                        '/native-qualification/' + invocation['invocationId'] + '/' + operation + '.response' and
                    DIGEST.fullmatch(result['responseSha256']),
                    'Fixed A13 actor result did not bind its immutable generation-native response')
            else:
                require(result['serviceId'] == service and
                    result['generationId'] == invocation['binding']['generationId'] and
                    result['targetIsolationProofSha256'] == request['context']['targetIsolationProofSha256'] and
                    result['sourceResumeProofSha256'] is None,
                    'Other native host actor is not target isolation-bound')
            return result
        time.sleep(.1)
    raise Refused('Bound host actor result absent; uncertain native operation must not replay')

def startup(request, initializer_ids):
    invocation, context = request['invocation'], request['context']
    require(invocation['binding']['phase'] == 'RESTORE' and isinstance(request['sourceOracle'], dict),
        'Only genuine original-state restore consumes an original oracle')
    source_bytes = protected(context['sourceOracleFile'])
    receipt_bytes = protected(context['restoreStartupReceiptFile'])
    require(DIGEST.fullmatch(context['sourceOracleFileSha256']) and
        sha(source_bytes) == context['sourceOracleFileSha256'] and
        json.loads(source_bytes, object_pairs_hook=unique) == request['sourceOracle'] and
        DIGEST.fullmatch(context['restoreStartupReceiptSha256']) and
        sha(receipt_bytes) == context['restoreStartupReceiptSha256'],
        'Executor-selected original oracle FILE bytes or typed receipt changed')
    receipt = json.loads(receipt_bytes, object_pairs_hook=unique)
    require(set(receipt) == RECEIPT and receipt['schemaVersion'] == 1 and
        receipt['serviceId'] == invocation['serviceId'] and receipt['variant'] == invocation['variant'] and
        receipt['sourceGeneration'] != receipt['targetGeneration'] == invocation['binding']['generationId'] and
        receipt['sourceOracleSha256'] == sha(source_bytes) and
        isinstance(receipt['snapshotId'], str) and len(receipt['snapshotId']) >= 8 and
        all(DIGEST.fullmatch(receipt[name]) for name in RECEIPT if name.endswith('ProofSha256') or
            name == 'effectiveCredentialRevisionHeadSha256') and
        receipt['effectiveCredentialRevisionHeadSha256'] == context['effectiveCredentialRevisionHeadSha256'] and
        receipt['nativeInitializerResults'] == {name: 'absent-from-restored-process-graph'
            for name in initializer_ids} and
        receipt['isolationProofSha256'] == context['targetIsolationProofSha256'],
        'Source held/import/private-running/isolation/initializer/revision proof not genuine')
    return receipt

class _OriginalHostTls(http.client.HTTPSConnection):
    def __init__(self, host, tls, address):
        super().__init__(host, port=443, timeout=20, context=tls)
        self.address = address
    def connect(self):
        stream = socket.create_connection((self.address or self.host, 443), 20)
        try: self.sock = self._context.wrap_socket(stream, server_hostname=self.host)
        except BaseException:
            stream.close(); raise

class NativeMtls:
    """Exact original native search node identity; no insecure TLS or arbitrary endpoint."""
    def __init__(self, context, role):
        require(role in ('admin', 'node'), 'Unapproved native certificate authority')
        target = context['opensearchNative']
        address = ipaddress.ip_address(target['address'])
        require(address.version == 4 and address.is_private and not address.is_loopback and
            target['host'] == 'opensearch' and target['port'] == 9200 and
            target['isolationProofSha256'] == context['targetIsolationProofSha256'],
            'Native search endpoint not isolated')
        self.address = str(address)
        self.tls = ssl.create_default_context(cadata=protected(target['caFile'], 65536).decode('ascii'))
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        cert = target[role + 'Cert']; key = target[role + 'Key']
        protected(cert, 65536); protected(key, 65536)
        self.tls.load_cert_chain(cert, key)
    def request(self, method, path, body=None):
        require(method in ('GET','POST','PUT','DELETE') and isinstance(path, str) and
            re.fullmatch(r'/[A-Za-z0-9_./%?=&-]{0,2047}', path) and
            (body is None or isinstance(body, bytes) and len(body) <= 1048576),
            'Foreign native OpenSearch operation')
        link = http.client.HTTPSConnection('opensearch', 9200, timeout=20, context=self.tls)
        # The DNS-less scoped client preserves verified SNI opensearch.
        link._create_connection = lambda _addr, _timeout, **_opts: socket.create_connection((self.address, 9200), 20)
        try:
            link.request(method, path, body, {'Content-Type':'application/json', 'Connection':'close'})
            response = link.getresponse(); data = response.read(1048577)
            require(len(data) <= 1048576, 'Oversized native search response')
            return response.status, data
        finally: link.close()

class Https:
    def __init__(self, service, context, phase, *, request=None):
        require(service in HOSTS and phase in ('INSTALL', 'RESTORE'), 'Foreign A12 origin')
        self.service = service
        self.host = HOSTS[service] if request is None else case_host(request, service)
        ca = protected(context['caFile'], 65536).decode('ascii', 'strict')
        self.tls = ssl.create_default_context(cadata=ca)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.address = None
        if phase == 'RESTORE':
            bridge = context['bridge']; address = ipaddress.ip_address(bridge['address'])
            require(bridge['originalHost'] == self.host and bridge['port'] == 443 and
                str(address) == context['qualifiedClientCaddyIp'] and
                bridge['isolationProofSha256'] == context['targetIsolationProofSha256'] and
                address.version == 4 and address.is_private and not address.is_loopback,
                'Restore did not use the original-hostname/SNI restricted bridge')
            self.address = str(address)
        else: require('bridge' not in context, 'Install cannot inherit a restore listener')
    def request(self, method, path, body=None, headers=None):
        require(method in ('GET', 'POST', 'PUT', 'DELETE', 'HEAD') and isinstance(path, str) and
            path.startswith('/') and not path.startswith('//') and len(path) <= 4096 and
            all(33 <= ord(char) < 127 and char != '\\' for char in path) and
            (body is None or isinstance(body, bytes) and len(body) <= 1048576),
            'Invalid or unbounded native service request')
        given = headers or {}
        require(all(isinstance(k, str) and isinstance(v, str) and not any(ch in k+v for ch in '\r\n')
            and k.lower() not in ('host', 'connection', 'content-length', 'transfer-encoding')
            for k, v in given.items()), 'Unsafe native protocol header')
        link = _OriginalHostTls(self.host, self.tls, self.address)
        try:
            link.request(method, path, body=body, headers={'Host': self.host, 'Connection': 'close',
                'Cache-Control': 'no-store', **given})
            response = link.getresponse(); data = response.read(1048577)
            require(len(data) <= 1048576, 'Unbounded original native response')
            return response.status, data, tuple(response.getheaders())
        finally: link.close()

def ha_websocket_commands(client, token, commands):
    """Native HA websocket with verified original SNI and a fixed bounded command list."""
    require(client.service == 'homeassistant' and
        isinstance(token, str) and len(token) in range(16, 4097) and
        isinstance(commands, list) and 1 <= len(commands) <= 3 and
        all(isinstance(item, dict) and item.get('type') in
            ('persistent_notification/get','config/auth/create',
             'config/auth_provider/homeassistant/create','config/auth/list') for item in commands),
        'Unsafe HA native frontend command or identity')
    key = base64.b64encode(os.urandom(16)).decode('ascii')
    stream = socket.create_connection((client.address or client.host, 443), 20)
    try:
        stream = client.tls.wrap_socket(stream, server_hostname=client.host)
        stream.settimeout(20)
        stream.sendall(('GET /api/websocket HTTP/1.1\r\nHost: ' + client.host + '\r\n'
            'Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ' + key +
            '\r\nSec-WebSocket-Version: 13\r\n\r\n').encode('ascii'))
        header = b''
        while b'\r\n\r\n' not in header and len(header) < 4096:
            piece = stream.recv(1)
            require(piece, 'Missing HA websocket upgrade')
            header += piece
        require(header.startswith(b'HTTP/1.1 101 ') and
            ('sec-websocket-accept: ' + base64.b64encode(hashlib.sha1(
                (key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()).lower()
            in header.decode('ascii').lower(), 'Unauthorized HA websocket upgrade')
        def readexact(length):
            data = b''
            while len(data) < length:
                more = stream.recv(length - len(data))
                require(more, 'HA websocket disconnected before readback')
                data += more
            return data
        def receive():
            opcode, size = readexact(2)
            require(opcode == 0x81 and size & 0x80 == 0, 'HA websocket non-text or masked server frame')
            count = size & 0x7f
            if count == 126: count = int.from_bytes(readexact(2), 'big')
            elif count == 127: count = int.from_bytes(readexact(8), 'big')
            require(count <= 65536, 'Unbounded HA frontend event')
            return json.loads(readexact(count), object_pairs_hook=unique)
        def send(value):
            payload = json.dumps(value, separators=(',', ':')).encode()
            require(len(payload) <= 4096, 'Unbounded HA websocket command')
            mask = os.urandom(4); length = len(payload)
            size = bytes([0x81, 0x80 | length]) if length < 126 else b'\x81\xfe' + struct.pack('!H', length)
            stream.sendall(size + mask + bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload)))
        require(receive().get('type') == 'auth_required', 'HA native UI auth handshake absent')
        send({'type':'auth','access_token':token})
        require(receive().get('type') == 'auth_ok', 'HA native UI token not authorized')
        results = []
        for identifier, item in enumerate(commands, 1):
            send({'id':identifier, **item})
            result = receive()
            require(result.get('id') == identifier and result.get('type') == 'result' and
                result.get('success') is True, 'HA native websocket operation failed; no replay')
            results.append(result['result'])
        return results
    finally: stream.close()

def ha_notification_over_ws(client, token, notification_id, message):
    require(re.fullmatch(r'[a-z][a-z0-9_-]{1,63}', notification_id) and
        isinstance(message, str) and len(message) < 512, 'Invalid original notification')
    rows = ha_websocket_commands(client,token,[{'type':'persistent_notification/get'}])[0]
    require(isinstance(rows, list) and any(row.get('notification_id') == notification_id and
        row.get('message') == message for row in rows), 'Exact HA frontend notification absent')

def chrome(context, host, phase, *, request=None):
    require(host in HOSTS.values() if request is None else host == case_host(request), 'Unapproved A12 browser host')
    binary = Path(context['browserExecutable'])
    require(binary.is_absolute() and binary.resolve() == binary and binary.is_file() and
        DIGEST.fullmatch(context['browserSha256']), 'Unpinned official browser executable')
    digest = hashlib.sha256()
    with binary.open('rb') as reader:
        for chunk in iter(lambda: reader.read(65536), b''): digest.update(chunk)
    require(digest.hexdigest() == context['browserSha256'], 'Official browser changed')
    args = ['--no-proxy-server', '--disable-extensions']
    if phase == 'RESTORE':
        bridge = context['bridge']; ip = ipaddress.ip_address(bridge['address'])
        require(bridge['originalHost'] == host and bridge['port'] == 443 and
            str(ip) == context['qualifiedClientCaddyIp'] and ip.version == 4 and
            ip.is_private and bridge['isolationProofSha256'] == context['targetIsolationProofSha256'],
            'Browser original-host bridge changed')
        args.append('--host-resolver-rules=MAP ' + host + ' ' + str(ip) + ', EXCLUDE localhost')
    return str(binary), args

def limit_browser(page, host, *, request=None):
    require(host in HOSTS.values() if request is None else host == case_host(request), 'Foreign A12 browser site')
    def rule(route):
        link = urlsplit(route.request.url)
        if link.scheme == 'https' and link.hostname == host and link.port is None:
            route.continue_()
        else: route.abort()
    page.route('**/*', rule)

def android_device(context, *argv, input_bytes=None):
    android = context['android']
    program = Path(android['adb'])
    require(program.is_absolute() and program.resolve() == program and program.is_file() and
        DIGEST.fullmatch(android['adbSha256']) and
        sha(program.read_bytes()) == android['adbSha256'] and
        re.fullmatch(r'emulator-\d{4}', android['serial']) and
        all(isinstance(arg, str) and len(arg) <= 4096 for arg in argv),
        'Official QClient emulator or pinned ADB tool changed')
    done = subprocess.run([str(program), '-s', android['serial'], *argv], input=input_bytes,
        capture_output=True, timeout=40, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    require(done.returncode == 0 and len(done.stdout) <= 1048576 and len(done.stderr) <= 4096,
        'Official Android UI acknowledgement uncertain; never replay')
    return done.stdout.decode('utf-8', 'strict')

def android_nodes(context):
    destination = '/sdcard/Download/p0v3-a12-ui-' + context['invocationId'] + '.xml'
    require(re.fullmatch(r'/sdcard/Download/p0v3-a12-ui-[a-z][a-z0-9-]{0,95}\.xml', destination),
        'Unsafe original device UI snapshot')
    android_device(context, 'shell', 'uiautomator', 'dump', destination)
    return list(ET.fromstring(android_device(context, 'shell', 'cat', destination)).iter('node'))

def android_tap(context, expression):
    matched = [n for n in android_nodes(context) if re.search(expression,
        ' '.join(filter(None, (n.get('text', ''), n.get('content-desc', '')))), re.I)]
    require(len(matched) == 1, 'Missing or ambiguous official Android control')
    point = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', matched[0].get('bounds', ''))
    require(point is not None, 'Native Android control has no coordinate')
    left, top, right, bottom = map(int, point.groups())
    require(0 <= left < right <= 1600 and 0 <= top < bottom <= 3400, 'Foreign Android display')
    android_device(context, 'shell', 'input', 'tap', str((left + right) // 2), str((top + bottom) // 2))

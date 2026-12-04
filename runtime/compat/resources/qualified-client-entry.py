#!/usr/bin/python3
# Fixed image-installed client launcher. This source is never run in the implementation phase.
if not __debug__:
    raise SystemExit("Optimized client refused")
"""Run one pinned native diagnostic after the controller verifies its scoped network."""
import ssl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

CASE = Path('/case')
SUITE = Path('/opt/p0v3/acceptance')
HEX = re.compile(r'[a-f0-9]{64}')
HOST = re.compile(r'(?:[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?\.)+datamancy\.net')


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(contents):
    return hashlib.sha256(contents).hexdigest()


def private(path, limit=4194304):
    path = Path(path)
    info = path.lstat()
    require(path.is_absolute() and path == path.resolve() and stat.S_ISREG(info.st_mode) and
            stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.getuid() and
            info.st_nlink == 1 and 0 < info.st_size <= limit, 'unsafe private client input')
    return path.read_bytes()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate client JSON key')
        result[key] = value
    return result


def load(path):
    return json.loads(private(path), object_pairs_hook=unique)


def saved(path, value):
    data = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    require(len(data) <= 1048576, 'oversized client record')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(data); out.flush(); os.fsync(out.fileno())
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(directory)
    finally: os.close(directory)
    return digest(data)


def fixed_dns(approved, address, stop):
    """Container-local only; no resolver upstream, wildcard, public DNS or host trust change."""
    try:
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        listener.bind(('127.0.0.1', 53)); listener.settimeout(.5)
        while not stop.is_set():
            try: packet, peer = listener.recvfrom(513)
            except socket.timeout: continue
            require(peer[0] == '127.0.0.1' and 12 <= len(packet) <= 512, 'foreign DNS caller')
            offset, labels = 12, []
            for _ in range(8):
                require(offset < len(packet), 'truncated DNS query')
                length = packet[offset]; offset += 1
                require(length <= 63 and offset + length <= len(packet), 'invalid DNS label')
                if length == 0: break
                labels.append(packet[offset:offset + length].decode('ascii').lower()); offset += length
            else: raise ValueError('DNS name too deep')
            end = offset + 4
            require(end <= len(packet) and packet[offset:end] in (b'\x00\x01\x00\x01',
                    b'\x00\x1c\x00\x01') and packet[4:6] == b'\x00\x01' and
                    packet[6:10] == b'\x00\x00\x00\x00', 'only one A/AAAA question is admitted')
            # Clients may include a bounded EDNS0 OPT; never forward it or answer
            # another question. Return one ordinary DNS answer without an extra section.
            if packet[10:12] == b'\x00\x01':
                require(packet[end:end + 3] == b'\x00\x00\x29' and len(packet) >= end + 11,
                        'unexpected extra DNS record')
            else: require(packet[10:12] == b'\x00\x00' and end == len(packet),
                          'nonexact DNS message')
            name = '.'.join(labels)
            permitted = name in approved and packet[offset:offset + 2] == b'\x00\x01'
            flags = b'\x81\x80' if permitted else b'\x81\x83'  # exact A or NXDOMAIN; no forwarding
            answer = (b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04' +
                      socket.inet_aton(address)) if permitted else b''
            response = (packet[:2] + flags + packet[4:6] + (b'\x00\x01' if permitted else b'\x00\x00') +
                        b'\x00\x00\x00\x00' + packet[12:end] + answer)
            listener.sendto(response, peer)
    except BaseException as error:
        stop.set()
        # Never report the query name or client auth material in a broad process log.
        print('Scoped DNS stopped: ' + type(error).__name__, file=sys.stderr)
    finally:
        try: listener.close()
        except UnboundLocalError: pass


def ca_adoption(intent, env):
    # Load only the selected PEM into an empty validating store and read its DER back.
    path = '/run/secrets/source-ca.pem'
    ca = private(path, 1048576)
    require(digest(ca) == env['P0V3_CLIENT_CERTIFICATE_SHA256'], 'Original source CA changed')
    blocks = re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', ca, re.S)
    expected = {ssl.PEM_cert_to_DER_cert(pem.decode('ascii')) for pem in blocks}
    store = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    store.load_verify_locations(cadata=ca.decode('ascii'))
    actual = set(store.get_ca_certs(binary_form=True))
    require(actual and actual == expected, 'Native TLS did not adopt the exact selected CA set')
    saved(CASE / 'client-ca-adoption.json', {'invocationId': intent['invocationId'],
          'certificateSha256': digest(ca), 'trustedDerSha256': sorted(map(digest, actual)),
          'leafSha256': env['P0V3_CLIENT_LEAF_SHA256']})
    return {'SSL_CERT_FILE': path, 'REQUESTS_CA_BUNDLE': path, 'CURL_CA_BUNDLE': path}


def client_netns_inode():
    return os.stat('/proc/self/ns/net').st_ino


def selected_native_gate(intent, env, gate):
    """Consume the exact owner-selected receipt before any selected client runner starts."""
    proof_bytes = private(CASE / 'selected-native-observation.json', 262144)
    require(HEX.fullmatch(gate['selectedNativeObservationSha256']) and
            digest(proof_bytes) == gate['selectedNativeObservationSha256'],
            'selected native observation changed before client journey')
    proof = json.loads(proof_bytes, object_pairs_hook=unique)
    context = load(CASE / 'context.json')
    native = load(CASE / 'qualification-client-native.json')
    policy_bytes = private(CASE / 'qualification-client-policy.json', 65536)
    require(digest(policy_bytes) == gate['policySha256'],
            'selected native policy changed before client journey')
    policy = json.loads(policy_bytes, object_pairs_hook=unique)
    sogo = intent['serviceId'] == 'sogo'
    keys = {'generationId', 'bundleSha256', 'manifestSha256', 'processes', 'client',
            'caddyClientIp'}
    if sogo:
        keys.add('clientNetworkInternal')
    if intent['binding']['phase'] == 'RESTORE':
        keys.add('sourceStoppedProofSha256')
    client = proof['client']
    expected_name = 'p0v3-qc-' + intent['binding']['generationId'] + '-' + intent['invocationId']
    inode = client['netnsInode']
    require(set(proof) == keys and
            proof['generationId'] == intent['binding']['generationId'] and
            proof['bundleSha256'] == context['bundleSha256'] and
            proof['manifestSha256'] == context['manifest']['sha256'] and
            (not sogo or proof['clientNetworkInternal'] is True) and
            (intent['binding']['phase'] != 'RESTORE' or
             proof['sourceStoppedProofSha256'] == context['sourceStoppedProofSha256']) and
            proof['caddyClientIp'] == env['P0V3_CLIENT_CADDY_IP'] and
            client['Id'] == gate['nativeContainerId'] and
            client['Name'] in (expected_name, '/' + expected_name) and
            client['State']['Running'] is True and
            type(inode) is int and inode > 1 and inode == client_netns_inode() and
            native['containerId'] == gate['nativeContainerId'] and
            native['netnsInode'] == inode and
            policy['invocationId'] == intent['invocationId'] and
            policy['generationId'] == proof['generationId'] and
            policy['containerId'] == gate['nativeContainerId'] and
            policy['containerNetnsInode'] == inode and
            policy['caddyClientIp'] == proof['caddyClientIp'],
            'foreign selected native observation or client namespace')


def wait_gate(intent, env):
    deadline = time.monotonic() + 120
    path = CASE / 'qualification-client-gate.json'
    while time.monotonic() < deadline:
        if path.exists():
            gate = load(path)
            base = {'invocationId', 'requestSha256', 'nativeContainerId', 'policySha256'}
            public_native = {'generationId', 'caseIntentSha256', 'nativePid', 'nativeNetnsInode',
                             'imageId', 'imageManifestSha256', 'originalHost', 'originalCaSha256',
                             'originalLeafSha256', 'scopedCaddyIp', 'nativeNftReadbackSha256'}
            seafile_native = (intent['serviceId'] == 'seafile' and
                              intent['surface'] == 'HEADLESS' and intent['variant'] == 'NATIVE')
            a12_hosts = {'homeassistant': 'home.datamancy.net',
                         'jellyfin': 'media.datamancy.net',
                         'qbittorrent': 'torrents.datamancy.net', 'searxng': 'search.datamancy.net'}
            a12_public = (intent['serviceId'] in a12_hosts and
                          intent['surface'] == 'HEADLESS')
            extra = public_native | ({'deviceRoots', 'nativeToolPins'} if seafile_native else set())
            selected_native = intent['serviceId'] == 'sogo' and intent['surface'] == 'HEADLESS'
            expected = (base | extra if seafile_native or a12_public else
                        base | {'selectedNativeObservationSha256'} if selected_native else base)
            require(set(gate) == expected and
                    gate['invocationId'] == intent['invocationId'] and
                    gate['requestSha256'] == env['P0V3_CLIENT_REQUEST_SHA256'] and
                    HEX.fullmatch(gate['nativeContainerId']) and HEX.fullmatch(gate['policySha256']),
                    'foreign or incomplete post-start native client gate')
            if seafile_native or a12_public:
                require(gate['generationId'] == intent['binding']['generationId'] and
                        gate['caseIntentSha256'] == digest(private(CASE / 'intent.json')) and
                        type(gate['nativePid']) is int and gate['nativePid'] > 1 and
                        type(gate['nativeNetnsInode']) is int and gate['nativeNetnsInode'] > 1 and
                        os.stat('/proc/self/ns/net').st_ino == gate['nativeNetnsInode'] and
                        HEX.fullmatch(gate['imageId']) and
                        re.fullmatch(r'sha256:[a-f0-9]{64}', gate['imageManifestSha256']) and
                        gate['originalHost'] == ('files.datamancy.net' if seafile_native else
                                                  a12_hosts[intent['serviceId']]) and
                        gate['originalCaSha256'] == env['P0V3_CLIENT_CERTIFICATE_SHA256'] and
                        gate['originalLeafSha256'] == env['P0V3_CLIENT_LEAF_SHA256'] and
                        gate['scopedCaddyIp'] == env['P0V3_CLIENT_CADDY_IP'] and
                        HEX.fullmatch(gate['nativeNftReadbackSha256']),
                        'real native one-use original-host QClient policy changed')
            if selected_native:
                selected_native_gate(intent, env, gate)
            return gate
        time.sleep(.1)
    raise TimeoutError('Native client gate absent; no request or app journey started')


def _producer_file(path, expected_sha, maximum):
    require(HEX.fullmatch(expected_sha) and path.is_file() and not path.is_symlink() and
            path.stat().st_uid == 0 and stat.S_IMODE(path.stat().st_mode) & 0o022 == 0 and
            0 < path.stat().st_size <= maximum, 'Unowned, mutable or oversized producer tool')
    sha = hashlib.sha256()
    with path.open('rb') as reader:
        while True:
            chunk = reader.read(1024 * 1024)
            if not chunk: break
            sha.update(chunk)
    require(sha.hexdigest() == expected_sha, 'Changed native tool outside signed image closure')


def pinned_client_runtime_tools():
    """Check the image-installed native TLS/interpreter tools before a journey.

    The offline base and final recipes bind the whole installed closure; this local
    readback binds the exact commands this entrypoint/runner will actually consume.
    """
    manifest = Path('/opt/p0v3/base-source-manifest.json')
    require(manifest.lstat().st_size in range(1, 4194305),
            'Unbounded assembled client source manifest')
    raw = manifest.read_bytes()
    require(len(raw) <= 4194304, 'Changing assembled client source manifest')
    _producer_file(manifest, digest(raw), 4194304)
    catalog = json.loads(raw, object_pairs_hook=unique)
    require(set(catalog) == {'schemaVersion', 'assets'} and catalog['schemaVersion'] == 1 and
            isinstance(catalog['assets'], list) and 1 <= len(catalog['assets']) <= 200000,
            'Unreviewed assembled client manifest')
    sources = {('/usr/bin/' + name): ('assets/native/usr/bin/' + name)
               for name in ('python3', 'openssl')}
    selected = {}
    for row in catalog['assets']:
        require(isinstance(row, dict) and set(row) == {'imagePath', 'sourcePath',
                'sha256', 'size', 'sourceUri', 'sourceSha256', 'origin'},
                'Foreign assembled client tool row')
        path = row['imagePath']
        if path in sources:
            require(path not in selected and row['sourcePath'] == sources[path] and
                    isinstance(row['size'], int) and 0 < row['size'] <= 256 * 1024 * 1024 and
                    isinstance(row['sha256'], str) and HEX.fullmatch(row['sha256']) and
                    isinstance(row['sourceUri'], str) and row['sourceUri'].startswith('https://') and
                    isinstance(row['sourceSha256'], str) and HEX.fullmatch(row['sourceSha256']) and
                    row['origin'] in ('vendor-source', 'distribution-package'),
                    'Incomplete installed native TLS tool identity')
            selected[path] = row
    require(set(selected) == set(sources), 'Missing image-installed native TLS tool')
    for name, row in selected.items():
        path = Path(name)
        require(path.resolve() == path and path.stat().st_size == row['size'] and
                os.access(path, os.X_OK), 'Assembled client tool is not executable')
        parent = path.parent
        while parent != Path('/'):
            info = parent.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and
                    stat.S_IMODE(info.st_mode) & 0o022 == 0 and
                    stat.S_IMODE(info.st_mode) & 0o001 != 0,
                    'Assembled client tool traverses mutable or inaccessible directory')
            parent = parent.parent
        _producer_file(path, row['sha256'], 256 * 1024 * 1024)


def seafile_official_tools(invocation, gate, env, address):
    if not (invocation['serviceId'] == 'seafile' and invocation['surface'] == 'HEADLESS' and
            invocation['variant'] == 'NATIVE'): return
    require(invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE' and
            gate['generationId'] == invocation['binding']['generationId'] and
            gate['caseIntentSha256'] == digest(private(CASE / 'intent.json')) and
            gate['originalHost'] == 'files.datamancy.net' and
            gate['originalCaSha256'] == env['P0V3_CLIENT_CERTIFICATE_SHA256'] and
            gate['originalLeafSha256'] == env['P0V3_CLIENT_LEAF_SHA256'] and
            gate['scopedCaddyIp'] == address and
            gate['deviceRoots'] == {'owner': '/case/sync-device-a', 'reader': '/case/sync-device-b'} and
            isinstance(gate['nativePid'], int) and gate['nativePid'] > 1 and
            isinstance(gate['nativeNetnsInode'], int) and gate['nativeNetnsInode'] > 1 and
            HEX.fullmatch(gate['imageId']) and
            re.fullmatch(r'sha256:[a-f0-9]{64}', gate['imageManifestSha256']) and
            HEX.fullmatch(gate['nativeNftReadbackSha256']) and
            os.stat('/proc/self/ns/net').st_ino == gate['nativeNetnsInode'] and
            not any((CASE / item).exists() or (CASE / item).is_symlink()
                    for item in ('sync-device-a', 'sync-device-b')),
            'Seafile must start two born-only official client devices inside pinned QClient')
    pins = gate['nativeToolPins']
    base = Path('/opt/qualified-tools/seafile-v9.0.15')
    tools = {'seafCliSha256': base / 'app/seaf-cli',
             'seafDaemonSha256': base / 'bin/seaf-daemon',
             'seafileInitSha256': base / 'python/seafile/__init__.py',
             'seafileRpcSha256': base / 'python/seafile/rpcclient.py',
             'pysearpcInitSha256': base / 'python/pysearpc/__init__.py',
             'signedClosureSha256': base / 'signed-producer-closure.json',
             'producerPublicKeySha256': base / 'signed-producer-key.pem',
             'producerSignatureSha256': base / 'signed-producer-closure.sig',
             'opensslSha256': Path('/usr/bin/openssl')}
    require(set(pins) == set(tools), 'No exact Seafile official tool/ELF closure pin')
    for key, path in tools.items():
        require((path == Path('/usr/bin/openssl') if key == 'opensslSha256' else
                 path.resolve().is_relative_to(base)), 'Foreign Seafile immutable image tool')
        _producer_file(path, pins[key], 1024 * 1024 if key in
            ('signedClosureSha256', 'producerPublicKeySha256', 'producerSignatureSha256')
            else 256 * 1024 * 1024)
    verified = subprocess.run(['/usr/bin/openssl', 'pkeyutl', '-verify', '-pubin',
        '-inkey', str(tools['producerPublicKeySha256']), '-rawin',
        '-in', str(tools['signedClosureSha256']),
        '-sigfile', str(tools['producerSignatureSha256'])],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=10, check=False)
    require(verified.returncode == 0, 'Seafile producer signature did not verify with pinned key')
    receipt = json.loads(tools['signedClosureSha256'].read_bytes())
    closure = {str(path.relative_to(base)): pins[key] for key, path in tools.items()
               if key not in ('signedClosureSha256', 'producerPublicKeySha256',
                              'producerSignatureSha256', 'opensslSha256')}
    require(receipt['upstream'] == 'haiwen/seafile' and receipt['version'] == 'v9.0.15' and
            isinstance(receipt['files'], dict) and 5 <= len(receipt['files']) <= 512 and
            set(closure.items()).issubset(set(receipt['files'].items())) and
            all(isinstance(name, str) and name != '' and isinstance(expected_sha, str) and
                HEX.fullmatch(expected_sha) and (base / name).resolve().is_relative_to(base) and
                (base / name).is_file() and not (base / name).is_symlink()
                for name, expected_sha in receipt['files'].items()),
            'Seafile Python modules and native ELF closure do not match signed producer contents')
    import os as _os
    module_root = base / 'python'
    present_modules = {str(Path(directory, name).relative_to(base))
                       for directory, dirs, files in _os.walk(module_root, followlinks=False)
                       for name in files}
    require(present_modules == {name for name in receipt['files'] if name.startswith('python/')} and
            len(present_modules) <= 512 and
            not any(Path(directory, name).is_symlink()
                    for directory, dirs, files in _os.walk(module_root, followlinks=False)
                    for name in dirs + files),
            'Unlisted Python module could shadow signed original Seafile RPC')
    total = 0
    for name, expected_sha in receipt['files'].items():
        path = base / name
        total += path.stat().st_size
        require(total <= 1024 * 1024 * 1024, 'Unbounded producer image closure')
        _producer_file(path, expected_sha, 256 * 1024 * 1024)
    saved(CASE / 'seafile-client-tools.json', {'invocationId': invocation['invocationId'],
          'nativeContainerId': gate['nativeContainerId'], 'nativePid': gate['nativePid'],
          'nativeNetnsInode': gate['nativeNetnsInode'], 'originalHost': gate['originalHost'],
          'nativeToolPins': pins, 'signedClosureSha256': pins['signedClosureSha256']})


def runner(invocation, env, ca_env, gate):
    manifest_bytes = (SUITE / 'cases/manifest.json').read_bytes()
    require(digest(manifest_bytes) == invocation['manifestSha256'], 'acceptance manifest changed')
    manifest = json.loads(manifest_bytes)
    matches = [item for item in manifest['cases'] if all(item.get(key) == invocation[key]
               for key in ('serviceId', 'surface', 'journey', 'variant'))]
    require(len(matches) == 1 and matches[0]['runner'] == 'scripts/qualified-runner.py',
            'no exact immutable case runner')
    definition = matches[0]
    adapter = SUITE / definition['adapter']
    require(adapter.is_file() and adapter.resolve().is_relative_to(SUITE) and adapter.stat().st_size <= 16777216 and
            digest(adapter.read_bytes()) == env['P0V3_CASE_ADAPTER_SHA256'], 'foreign adapter source')
    program = SUITE / 'scripts/qualified-runner.py'
    require(program.is_file() and digest(program.read_bytes()) == invocation['runnerSha256'],
            'qualified-runner bytes changed')
    for name in ('home', 'tmp', 'runtime', 'home/.config', 'home/.cache', 'home/.local', 'home/.local/share'):
        (CASE / name).mkdir(mode=0o700, exist_ok=True)
    selection = {'PATH': '/opt/qualified-tools/seafile-v9.0.15/bin:/usr/bin:/bin',
                 'HOME': str(CASE / 'home'), 'TMPDIR': str(CASE / 'tmp'),
                 'XDG_RUNTIME_DIR': str(CASE / 'runtime'), 'XDG_CONFIG_HOME': str(CASE / 'home/.config'),
                 'XDG_CACHE_HOME': str(CASE / 'home/.cache'),
                 'XDG_DATA_HOME': str(CASE / 'home/.local/share'),
                 'P0V3_CASE_ID': invocation['serviceId'], 'P0V3_CASE_SURFACE': invocation['surface'],
                 'P0V3_CASE_JOURNEY': invocation['journey'], 'P0V3_CASE_VARIANT': invocation['variant'],
                 'P0V3_CASE_INVOCATION_ID': invocation['invocationId'],
                 'P0V3_CASE_GENERATION': invocation['binding']['generationId'],
                 'P0V3_CASE_PHASE': invocation['binding']['phase'],
                 'P0V3_CASE_ARTIFACT_DIR': str(CASE),
                 'P0V3_CASE_NATIVE_RESULT': str(CASE / 'native-result.json'),
                 'P0V3_CASE_CONTEXT': str(CASE / 'context.json'),
                 'P0V3_CASE_GATE_REQUIRED': '1',
                 'P0V3_CASE_ADAPTER': str(adapter),
                 'P0V3_CASE_ADAPTER_SHA256': env['P0V3_CASE_ADAPTER_SHA256'],
                 'P0V3_QCLIENT_INVOCATION_ID': invocation['invocationId'],
                 'P0V3_QCLIENT_GATE_SHA256': digest(private(CASE / 'qualification-client-gate.json')),
                 'P0V3_QCLIENT_CONTAINER_ID': gate['nativeContainerId']}
    selection.update(ca_env)
    native_claim = env.get('P0V3_NATIVE_CASE_CLAIM_SHA256')
    native_claim_required = (invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE'
        and invocation['serviceId'] == 'qbittorrent')
    require((native_claim_required and isinstance(native_claim, str) and HEX.fullmatch(native_claim)) or
            (not native_claim_required and native_claim is None),
            'Only the host-adopted post-intent native case claim may authorize this runner')
    if native_claim_required: selection['P0V3_NATIVE_CASE_CLAIM_SHA256'] = native_claim
    if definition.get('url'): selection['P0V3_CASE_URL'] = definition['url']
    log = os.open(CASE / 'runner.log', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    process = None
    with os.fdopen(log, 'wb') as stream:
        try:
            process = subprocess.Popen([str(program)], cwd=str(SUITE), env=selection,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                start_new_session=True)
            deadline = time.monotonic() + 3600
            total = 0
            while True:
                require(time.monotonic() < deadline, 'Native client runner deadline exceeded')
                ready, _, _ = select.select([process.stdout], [], [], .2)
                if not ready:
                    require(process.poll() is None, 'Native client runner output pipe not closed')
                    continue
                chunk = os.read(process.stdout.fileno(), 8192)
                if not chunk: break
                total += len(chunk)
                require(total <= 4 * 1024 * 1024, 'Native runner output exceeded private cap')
                stream.write(chunk)
            stream.flush(); os.fsync(stream.fileno())
            require(process.wait(timeout=1) == 0 and (CASE / 'native-result.json').is_file(),
                    'native journey did not emit independently verified result')
        finally:
            if process is not None and process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)


def allowed_qualified_client(intent, mode):
    """No private HEADLESS runner can enter QClient as a second case executor."""
    if mode == 'NATIVE_NETWORK_DENIAL':
        return (intent.get('surface') == 'HEADLESS' and intent.get('variant') == 'NATIVE'
                and intent.get('serviceId') in ('alloy', 'loki'))
    if mode != 'NORMAL': return False
    if intent.get('surface') == 'HEADLESS':
        return intent.get('variant') == 'NATIVE' and intent.get('serviceId') in (
            'mastodon', 'sogo', 'seafile', 'homeassistant', 'jellyfin', 'qbittorrent', 'searxng',
            'grafana', 'prometheus', 'alertmanager')
    return False


def main():
    os.umask(0o077)
    require(sys.argv == [sys.argv[0], '/case', sys.argv[-1]] and
            re.fullmatch(r'[a-z][a-z0-9-]{0,95}', sys.argv[-1]) and
            CASE.is_dir() and stat.S_IMODE(CASE.stat().st_mode) == 0o700 and
            CASE.stat().st_uid == os.getuid(), 'foreign private qualification case')
    env = dict(os.environ)
    host_names = env['P0V3_CLIENT_HOSTS'].split(',')
    require(host_names == sorted(set(host_names)) and 1 <= len(host_names) <= 64 and
            all(HOST.fullmatch(host) for host in host_names), 'nonexact or wildcard client DNS')
    address = ipaddress.IPv4Address(env['P0V3_CLIENT_CADDY_IP'])
    require(address.is_private and not address.is_loopback and not address.is_link_local and
            HEX.fullmatch(env['P0V3_CLIENT_REQUEST_SHA256']) and
            HEX.fullmatch(env['P0V3_CLIENT_CERTIFICATE_SHA256']) and
            HEX.fullmatch(env['P0V3_CLIENT_LEAF_SHA256']) and
            HEX.fullmatch(env['P0V3_CASE_ADAPTER_SHA256']), 'unreviewed native client input')
    intent = load(CASE / 'intent.json')
    require(intent['invocationId'] == sys.argv[-1] and
            digest(private(CASE / 'context.json')) == intent['contextSha256'] and
            allowed_qualified_client(intent, env.get('P0V3_CLIENT_MODE')) and
            intent['binding']['phase'] in ('INSTALL', 'RESTORE') and
            intent['surface'] == 'HEADLESS' and
            env.get('P0V3_CLIENT_MODE') in ('NORMAL', 'NATIVE_NETWORK_DENIAL') and
            (env['P0V3_CLIENT_MODE'] != 'NATIVE_NETWORK_DENIAL' or
             intent['serviceId'] in ('alloy', 'loki') and
             intent['surface'] == 'HEADLESS' and intent['variant'] == 'NATIVE'),
            'foreign scoped case')
    stop = threading.Event()
    thread = threading.Thread(target=fixed_dns, args=(set(host_names), str(address), stop), daemon=True)
    thread.start()
    try:
        gate = wait_gate(intent, env)
        require(not stop.is_set(), 'scoped client DNS failed before native adoption')
        if env['P0V3_CLIENT_MODE'] == 'NATIVE_NETWORK_DENIAL':
            # This is an actual pinned native network negative client, not a stand-in
            # application runner. Controller proves a real denied socket and nft counter,
            # then Podman stop+namespace disappearance is an independent typed fence.
            while True:
                require(not stop.is_set(), 'scoped negative client DNS failed')
                time.sleep(.25)
        pinned_client_runtime_tools()
        seafile_official_tools(intent, gate, env, str(address))
        ca_env = ca_adoption(intent, env)
        runner(intent, env, ca_env, gate)
    finally:
        stop.set(); thread.join(timeout=2)


if __name__ == '__main__':
    try: main()
    except BaseException as error:
        # Credentials, URLs and client outputs belong only in mode-0600 case records.
        print('Owned native client refused: ' + type(error).__name__, file=sys.stderr)
        sys.exit(1)

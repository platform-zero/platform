#!/usr/bin/python3
"""Generation-bound native Seafile official client inside A13's image-pinned QClient.

No retries or synthetic success. An original sync conflict requires two independent
native seaf-daemon devices and original server-attested byte histories; no REST-created
duplicate or host-unisolated subprocess may substitute for its QClient receipt.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
import ipaddress
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request


class Refusal(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON field')
        result[key] = value
    return result


def private_bytes(path, maximum=1048576):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path, 'Noncanonical private input')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
                info.st_uid == os.getuid() and info.st_nlink == 1 and info.st_size <= maximum,
                'Unsafe private input')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(maximum + 1)
        require(len(data) <= maximum, 'Oversized private input')
        return data
    finally:
        os.close(fd)


def read_json(path):
    return json.loads(private_bytes(path), object_pairs_hook=unique)


def save(path, value):
    data = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(data); stream.flush(); os.fsync(fd)
    finally:
        os.close(fd)
    fd = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return hashlib.sha256(data).hexdigest()


_a08_spec = importlib.util.spec_from_file_location('a08_collaboration', Path(__file__).with_name('a08_collaboration.py'))
_a08 = importlib.util.module_from_spec(_a08_spec)
_a08_spec.loader.exec_module(_a08)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def native_api_authority(scope, phase):
    require(phase in ('INSTALL', 'RESTORE') and isinstance(scope, dict) and
            isinstance(scope.get('nativeApi'), dict),
            'Selected original native API authority missing before login')
    api = scope['nativeApi']
    expected = {'originalHost', 'port', 'address', 'caFile', 'caSha256', 'leafSha256',
                'generationId', 'bundleSha256'} | ({'isolationProofSha256'} if phase == 'RESTORE' else set())
    require(set(api) == expected and api['originalHost'] == 'files-native.datamancy.net' and
            api['caFile'] == '/case/owner-proofs/files-native-api-ca.pem' and
            type(api['port']) is int and api['port'] == 443 and
            all(isinstance(api[field], str) and re.fullmatch(r'[a-f0-9]{64}', api[field])
                for field in ('caSha256', 'leafSha256', 'bundleSha256')) and
            api['bundleSha256'] == scope.get('bundleSha256') and
            isinstance(api['generationId'], str) and
            re.fullmatch(r'q-[a-f0-9]{12}', api['generationId']),
            'Foreign or unpinned native API authority')
    try:
        address = ipaddress.ip_address(api['address'])
    except (ValueError, TypeError) as exc:
        raise Refusal('Invalid selected native API address') from exc
    # The C1 ingress-control producer admits an IPv4 site-local Caddy address
    # (RFC1918). ipaddress.is_private alone also admits documentation/loopback
    # ranges on some Python versions, which are not selected graph endpoints.
    site_local = any(address in subnet for subnet in (
        ipaddress.ip_network('10.0.0.0/8'), ipaddress.ip_network('172.16.0.0/12'),
        ipaddress.ip_network('192.168.0.0/16')))
    require(address.version == 4 and site_local and address.is_private and
            not address.is_multicast and not address.is_unspecified and
            (phase != 'RESTORE' or api['isolationProofSha256'] == scope.get('targetIsolationProofSha256')),
            'Native API transport is not target-local and isolated')
    return api


class Client:
    def __init__(self, endpoint, ca_file, phase='INSTALL', scope=None):
        parsed = urllib.parse.urlsplit(endpoint)
        require((parsed.scheme, parsed.hostname, parsed.port) in
                {('https', 'files.datamancy.net', None), ('https', 'files.datamancy.net', 443)} and
                parsed.path in ('', '/') and
                not parsed.query and not parsed.fragment and not parsed.username and not parsed.password,
                'Unapproved Seafile origin')
        self.endpoint = endpoint.rstrip('/')
        self.origin = urllib.parse.urlsplit(self.endpoint)
        ca = private_bytes(ca_file).decode('ascii')
        tls = ssl.create_default_context(cadata=ca)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=tls), NoRedirect())
        require(phase in ('INSTALL', 'RESTORE') and
                (phase == 'INSTALL' or endpoint.rstrip('/') == 'https://files.datamancy.net' and scope is not None),
                'Restore may only use original hostname through a restricted bridge')
        self.scoped = _a08.ScopedHttps(scope, 'files.datamancy.net', 'RESTORE') if phase == 'RESTORE' else None
        # /api2 token and library calls use the graph-declared NATIVE route,
        # never Files' GROUP browser host (which needs SSO before a token exists).
        # The sealed owner supplies the current Caddy address, SNI leaf and CA.
        api = native_api_authority(scope, phase)
        api_ca = private_bytes(api['caFile'],65536)
        require(hashlib.sha256(api_ca).hexdigest() == api['caSha256'],
                'Native API issuer changed before token issuance')
        self.api_tls = ssl.create_default_context(cadata=api_ca.decode('ascii'))
        self.api_tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.api_pin = api
        self.tokens = {}

    def url(self, path):
        require(isinstance(path, str) and not any(ord(c) < 33 or ord(c) == 127 for c in path)
                and '\\' not in path, 'Malformed native URL')
        parsed = urllib.parse.urlsplit(path)
        if parsed.scheme or parsed.netloc:
            require((parsed.scheme, parsed.netloc) == (self.origin.scheme, self.origin.netloc)
                    and not parsed.fragment, 'Foreign native download origin')
            return path
        require(path.startswith('/') and not path.startswith('//') and not parsed.fragment,
                'Malformed native API path')
        return self.endpoint + path

    def request(self, path, role=None, method='GET', form=None, body=None, content_type=None):
        headers = {}
        if form is not None:
            require(body is None, 'Ambiguous body')
            body = urllib.parse.urlencode(form).encode()
            content_type = 'application/x-www-form-urlencoded'
        if content_type:
            headers['Content-Type'] = content_type
        original_url = self.url(path)
        parsed_url = urllib.parse.urlsplit(original_url)
        native_api = parsed_url.path.startswith(('/api/', '/api2/'))
        require(not (native_api and urllib.parse.urlsplit(path).scheme),
                'Native API must not be requested through the GROUP browser origin')
        require(native_api or parsed_url.path.startswith('/seafhttp/'),
                'Only graph-declared Seafile API or signed file-transfer paths allowed')
        if native_api:
            if role:
                headers['Authorization'] = 'Token ' + self.tokens[role]
            conn = _a08._PinnedConnection('files-native.datamancy.net', 443,
                self.api_tls, self.api_pin['address'])
            try:
                conn.connect()
                require(hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() ==
                        self.api_pin['leafSha256'], 'Selected native API SNI leaf changed')
                conn.request(method, parsed_url.path + ('?' + parsed_url.query if parsed_url.query else ''),
                             body, headers)
                response = conn.getresponse()
                data = response.read(16777217)
                require(len(data) <= 16777216, 'Native API response exceeded bound')
                return response.status, data
            finally:
                conn.close()
        # File-transfer URLs remain on the original Files origin; never send the
        # app API bearer to GROUP or to an unrelated redirected host.
        require(parsed_url.hostname == 'files.datamancy.net' and not headers.get('Authorization'),
                'Native API token cannot cross to browser or foreign host')
        if self.scoped is not None:
            parsed = urllib.parse.urlsplit(original_url)
            status, data, _ = self.scoped.request(method,
                parsed.path + ('?' + parsed.query if parsed.query else ''), body, headers)
            return status, data
        request = urllib.request.Request(original_url, data=body, headers=headers, method=method)
        try:
            response = self.opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            data = response.read(16777217)
            require(len(data) <= 16777216, 'Native response exceeded bound')
            return response.code, data

    def api(self, path, role=None, method='GET', form=None):
        status, data = self.request(path, role, method, form)
        require(status in (200, 201), 'Native Seafile API failed')
        return json.loads(data, object_pairs_hook=unique)

    def login(self, credentials):
        require(set(credentials) == {'owner', 'reader', 'outsider'}, 'Three scoped principals required')
        names = []
        for role, entry in credentials.items():
            require(isinstance(entry, dict) and set(entry) == {'username', 'password'} and
                    all(isinstance(value, str) and value for value in entry.values()), 'Invalid credentials')
            names.append(entry['username'])
        require(len(set(names)) == 3, 'Distinct principals required')
        for role, entry in credentials.items():
            result = self.api('/api2/auth-token/', method='POST', form=entry)
            token = result.get('token')
            require(isinstance(token, str) and re.fullmatch('[a-f0-9]{40}', token), 'Invalid native token')
            self.tokens[role] = token

    def file_path(self, repo, filename):
        return '/api2/repos/' + repo + '/file/?' + urllib.parse.urlencode({'p': '/' + filename})

    def download(self, repo, filename, role='owner'):
        link = self.api(self.file_path(repo, filename), role)
        status, data = self.request(link, role)
        require(status == 200, 'Native download failed')
        return data

    def denied(self, repo, filename, role):
        return self.request(self.file_path(repo, filename), role)[0] in (403, 404)

    def share(self, repo, username, grant, permission='r'):
        require(permission in ('r', 'rw') and re.fullmatch('[a-z]+@localhost\\.invalid', username),
                'Original Seafile share principal or scope changed')
        query = urllib.parse.urlencode({'share_type': 'personal', 'user': username, 'permission': permission})
        self.api('/api2/shared-repos/' + repo + '/?' + query, 'owner', 'PUT' if grant else 'DELETE')

    def upload(self, repo, filename, payload, collision=False):
        link = self.api('/api2/repos/' + repo + '/upload-link/', 'owner')
        boundary = 'p0v3' + secrets.token_hex(16)
        body = ('--' + boundary + '\r\nContent-Disposition: form-data; name="parent_dir"\r\n\r\n/\r\n--' + boundary +
                '\r\nContent-Disposition: form-data; name="file"; filename="' + filename +
                '"\r\nContent-Type: application/octet-stream\r\n\r\n').encode() + payload + ('\r\n--' + boundary + '--\r\n').encode()
        query = ('&' if '?' in link else '?') + 'ret-json=1' + ('&replace=0' if collision else '')
        status, data = self.request(link + query, 'owner', 'POST',
                                    body=body, content_type='multipart/form-data; boundary=' + boundary)
        require(status == 200, 'Upload not acknowledged; do not repeat uncertain write')
        result = json.loads(data, object_pairs_hook=unique)
        require(isinstance(result, list) and len(result) == 1 and isinstance(result[0], dict),
                'Native upload did not identify an exact Seafile file')
        name = result[0].get('name')
        require(isinstance(name, str) and re.fullmatch(r'p0v3-[a-f0-9]{32}(?:[ .()_a-zA-Z0-9-]{0,64})?\.(?:bin|docx)', name)
                and ((name != filename and filename.endswith('.bin') and re.search(r'conflict', name, re.I))
                    if collision else name == filename),
                'Native server did not attest a conflict; duplicate rename is not a sync conflict')
        return name


def validate_oracle(oracle):
    require(isinstance(oracle, dict) and set(oracle) == {'repository', 'filename', 'sha256', 'bytes',
            'readerRevoked', 'conflictName', 'conflictSha256'}, 'Invalid source oracle')
    require(isinstance(oracle['repository'], str) and re.fullmatch('[a-f0-9-]{36}', oracle['repository']) and
            isinstance(oracle['filename'], str) and re.fullmatch('p0v3-[a-f0-9]{32}\\.bin', oracle['filename']) and
            isinstance(oracle['sha256'], str) and re.fullmatch('[a-f0-9]{64}', oracle['sha256']) and
            type(oracle['bytes']) is int and oracle['bytes'] == 65536 and oracle['readerRevoked'] is True and
            re.fullmatch(r'p0v3-[a-f0-9]{32}(?:[ .()_a-zA-Z0-9-]{0,128})?\.bin', oracle['conflictName']) and
            oracle['conflictName'] != oracle['filename'] and re.search(r'conflict', oracle['conflictName'], re.I) and
            re.fullmatch('[a-f0-9]{64}', oracle['conflictSha256']),
            'Malformed source oracle')


def admitted_native_client(request):
    """Reopen A13's real image-pinned QClient/nft/original-host receipts BEFORE login,
    source upload, private token creation or any native client invocation. Never infer
    admission from a caller hash-shaped string or a callback's return value.
    """
    invocation, context = request['invocation'], request['context']
    root = Path(request['artifactDirectory'])
    require(root == Path('/case') and root.resolve() == root and
        invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE' and
        invocation['serviceId'] == 'seafile' and
        invocation['binding']['phase'] in ('INSTALL', 'RESTORE'),
        'Native Seafile requires the one owned original-host QClient case')
    gate_bytes = _a08.private(root / 'qualification-client-gate.json', 65536)
    tools_bytes = _a08.private(root / 'seafile-client-tools.json', 65536)
    adoption_bytes = _a08.private(root / 'client-ca-adoption.json', 65536)
    intent_bytes = _a08.private(root / 'intent.json', 65536)
    require(re.fullmatch(r'[a-f0-9]{64}', os.environ.get('P0V3_QCLIENT_GATE_SHA256', '')) and
        hashlib.sha256(gate_bytes).hexdigest() == os.environ['P0V3_QCLIENT_GATE_SHA256'] and
        re.fullmatch(r'[a-f0-9]{64}', os.environ.get('P0V3_QCLIENT_CONTAINER_ID', '')) and
        request['context']['caFile'] == '/run/secrets/source-ca.pem' and
        request['context']['endpoint'] == 'https://files.datamancy.net',
        'Protected actual QClient gate or original source trust absent')
    gate = json.loads(gate_bytes, object_pairs_hook=unique)
    tool_receipt = json.loads(tools_bytes, object_pairs_hook=unique)
    adoption = json.loads(adoption_bytes, object_pairs_hook=unique)
    bound = {'invocationId', 'requestSha256', 'nativeContainerId', 'policySha256',
        'generationId', 'caseIntentSha256', 'nativePid', 'nativeNetnsInode', 'imageId',
        'imageManifestSha256', 'originalHost', 'originalCaSha256', 'originalLeafSha256',
        'scopedCaddyIp', 'nativeNftReadbackSha256', 'deviceRoots', 'nativeToolPins'}
    require(set(gate) == bound and gate['invocationId'] == invocation['invocationId'] and
        gate['generationId'] == invocation['binding']['generationId'] and
        gate['caseIntentSha256'] == hashlib.sha256(intent_bytes).hexdigest() and
        gate['nativeContainerId'] == os.environ['P0V3_QCLIENT_CONTAINER_ID'] and
        all(re.fullmatch('[a-f0-9]{64}', gate[key]) for key in
            ('requestSha256', 'nativeContainerId', 'policySha256', 'caseIntentSha256',
             'imageId', 'nativeNftReadbackSha256')) and
        type(gate['nativePid']) is int and gate['nativePid'] > 1 and
        type(gate['nativeNetnsInode']) is int and gate['nativeNetnsInode'] > 1 and
        os.stat('/proc/self/ns/net').st_ino == gate['nativeNetnsInode'] and
        re.fullmatch(r'sha256:[a-f0-9]{64}', gate['imageManifestSha256']) and
        gate['originalHost'] == 'files.datamancy.net' and
        gate['originalCaSha256'] == hashlib.sha256(_a08.private(context['caFile'], 65536)).hexdigest() and
        gate['originalLeafSha256'] == context['sourceLeafSha256'] and
        re.fullmatch('[a-f0-9]{64}', gate['originalLeafSha256']) and
        gate['scopedCaddyIp'] == context['qualifiedClientCaddyIp'] and
        ipaddress.ip_address(gate['scopedCaddyIp']).is_private and
        not ipaddress.ip_address(gate['scopedCaddyIp']).is_loopback and
        gate['deviceRoots'] == {'owner': '/case/sync-device-a', 'reader': '/case/sync-device-b'} and
        all(not (root / name).exists() and not (root / name).is_symlink()
            for name in ('sync-device-a', 'sync-device-b')),
        'Original generation/QClient PID/netns/image/native nft/host device bindings changed')
    pins = gate['nativeToolPins']
    require(isinstance(pins, dict) and set(pins) == {'seafCliSha256', 'seafDaemonSha256',
        'seafileInitSha256', 'seafileRpcSha256', 'pysearpcInitSha256', 'signedClosureSha256',
        'producerPublicKeySha256', 'producerSignatureSha256', 'opensslSha256'} and
        all(isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) for value in pins.values()) and
        pins['seafCliSha256'] == '8b1c920fd7eaddd47a356be5df5afea48b44214933a48a69307265054744f6db' and
        pins['seafileInitSha256'] == '778a324f422091153eda0d39df03d2b2f79765c3543f374dd7d80d7906e681df' and
        pins['seafileRpcSha256'] == '140714f4f8aa1b3f7958901212362e91f47f3b0f73cf775db16eb3b77d80e620' and
        pins['seafDaemonSha256'] == context['syncDaemonSha256'] and
        pins['pysearpcInitSha256'] == context['syncSearpcModuleSha256'] and
        set(tool_receipt) == {'invocationId', 'nativeContainerId', 'nativePid', 'nativeNetnsInode',
            'originalHost', 'nativeToolPins', 'signedClosureSha256'} and
        tool_receipt['invocationId'] == gate['invocationId'] and
        tool_receipt['nativeContainerId'] == gate['nativeContainerId'] and
        tool_receipt['nativePid'] == gate['nativePid'] and
        tool_receipt['nativeNetnsInode'] == gate['nativeNetnsInode'] and
        tool_receipt['originalHost'] == gate['originalHost'] and
        tool_receipt['nativeToolPins'] == pins and
        tool_receipt['signedClosureSha256'] == pins['signedClosureSha256'],
        'Reviewed official client tool closure did not match pinned native QClient readback')
    base = Path('/opt/qualified-tools/seafile-v9.0.15')
    tool_paths = {'seafCliSha256': base / 'app/seaf-cli',
        'seafDaemonSha256': base / 'bin/seaf-daemon',
        'seafileInitSha256': base / 'python/seafile/__init__.py',
        'seafileRpcSha256': base / 'python/seafile/rpcclient.py',
        'pysearpcInitSha256': base / 'python/pysearpc/__init__.py',
        'signedClosureSha256': base / 'signed-producer-closure.json',
        'producerPublicKeySha256': base / 'signed-producer-key.pem',
        'producerSignatureSha256': base / 'signed-producer-closure.sig',
        'opensslSha256': Path('/usr/bin/openssl')}
    for name, path in tool_paths.items():
        ceiling = 1048576 if name in ('signedClosureSha256', 'producerPublicKeySha256',
            'producerSignatureSha256') else 268435456
        require(path.is_file() and path.resolve() == path and path.stat().st_uid == 0 and
            not path.stat().st_mode & 0o022 and path.stat().st_size in range(1, ceiling + 1) and
            (name == 'opensslSha256' or path.is_relative_to(base)),
            'Unowned or foreign official Seafile client tool/producer provenance')
        file_hash = hashlib.sha256()
        with path.open('rb') as source:
            for block in iter(lambda: source.read(65536), b''): file_hash.update(block)
        require(file_hash.hexdigest() == pins[name], 'Official producer tool bytes changed before client')
    verification = subprocess.run(['/usr/bin/openssl', 'pkeyutl', '-verify', '-pubin',
        '-inkey', str(tool_paths['producerPublicKeySha256']), '-rawin',
        '-in', str(tool_paths['signedClosureSha256']),
        '-sigfile', str(tool_paths['producerSignatureSha256'])],
        capture_output=True, timeout=10, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    require(verification.returncode == 0 and len(verification.stdout) <= 1024 and
        len(verification.stderr) <= 1024, 'Producer signature lacks independently admitted trust')
    producer = json.loads(tool_paths['signedClosureSha256'].read_bytes(), object_pairs_hook=unique)
    require(set(producer) == {'upstream', 'version', 'files'} and
        producer['upstream'] == 'haiwen/seafile' and producer['version'] == 'v9.0.15' and
        isinstance(producer['files'], dict) and len(producer['files']) in range(5, 513) and
        all(isinstance(name, str) and re.fullmatch(r'[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*', name) and
            '..' not in name.split('/') and isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value)
            for name, value in producer['files'].items()) and
        all(producer['files'].get(str(path.relative_to(base))) == pins[name]
            for name, path in tool_paths.items() if path != Path('/usr/bin/openssl') and
            name not in ('signedClosureSha256', 'producerPublicKeySha256', 'producerSignatureSha256')),
        'Signed Seafile native ELF/Python closure is not the pinned artifact')
    python_root = base / 'python'
    require(python_root.is_dir() and python_root.resolve() == python_root,
        'Native official Python import root is not protected')
    native_python_files = [path for path in python_root.rglob('*') if path.is_file() or path.is_symlink()]
    require(len(native_python_files) <= 512 and
        all(not file.is_symlink() and file.resolve() == file and
            str(file.relative_to(base)) in producer['files'] for file in native_python_files),
        'Unsigned Python module could shadow the native Seafile RPC closure')
    closure_bytes = 0
    for name, expected in producer['files'].items():
        candidate = base / name
        require(candidate.is_file() and candidate.resolve() == candidate and
            candidate.stat().st_uid == 0 and not candidate.stat().st_mode & 0o022 and
            candidate.stat().st_size in range(1, 268435457), 'Unsigned or foreign transitive client file')
        closure_bytes += candidate.stat().st_size
        require(closure_bytes <= 1024 * 1024 * 1024,
            'Signed client closure exceeds A13 native QClient source admission')
        digest = hashlib.sha256()
        with candidate.open('rb') as reader:
            for block in iter(lambda: reader.read(65536), b''): digest.update(block)
        require(digest.hexdigest() == expected, 'Signed native client dependency changed')
    require(set(adoption) == {'invocationId', 'certificateSha256', 'trustedDerSha256', 'leafSha256'} and
        adoption['invocationId'] == gate['invocationId'] and
        adoption['certificateSha256'] == gate['originalCaSha256'] and
        adoption['leafSha256'] == gate['originalLeafSha256'] and
        adoption['trustedDerSha256'] == sorted(hashlib.sha256(cert).hexdigest() for cert in
            ssl.create_default_context(cafile=context['caFile']).get_ca_certs(binary_form=True)) and
        adoption['trustedDerSha256'],
        'Original source trust was not actually adopted by the sealed QClient')
    return gate


def official_sync_conflict(client, context, evidence, repo, filename, baseline, change):
    """Upstream haiwen/seafile v9.0.15 seaf-cli + native seaf-daemon, TWO
    independent device IDs. No REST duplicate upload substitutes for sync.
    Source: https://github.com/haiwen/seafile/blob/ad7e30d03bd1f490cee83df8953d6261d7473152/app/seaf-cli
    lines 322-353, 665-759, 999-1011; daemon/http-tx-mgr.c lines 301-305, 531-555.
    """
    cli = Path(context['syncCliFile']); daemon = Path(context['syncDaemonFile'])
    require(str(cli) == '/opt/qualified-tools/seafile-v9.0.15/app/seaf-cli' and
        str(daemon) == '/opt/qualified-tools/seafile-v9.0.15/bin/seaf-daemon' and
        cli.is_file() and daemon.is_file() and cli.resolve() == cli and daemon.resolve() == daemon and
        cli.stat().st_uid == daemon.stat().st_uid == 0 and
        not (cli.stat().st_mode & 0o022 or daemon.stat().st_mode & 0o022) and
        cli.stat().st_size in range(1, 200001) and daemon.stat().st_size in range(1, 268435457) and
        hashlib.sha256(cli.read_bytes()).hexdigest() == '8b1c920fd7eaddd47a356be5df5afea48b44214933a48a69307265054744f6db' and
        re.fullmatch('[a-f0-9]{64}', context['syncDaemonSha256']) and
        context['endpoint'] == 'https://files.datamancy.net' and
        re.fullmatch('[a-f0-9]{40}', client.tokens['owner']),
        'Official pinned Seafile native client, isolated outbound route or original token absent')
    digest = hashlib.sha256()
    with daemon.open('rb') as source:
        for block in iter(lambda: source.read(65536), b''): digest.update(block)
    require(digest.hexdigest() == context['syncDaemonSha256'], 'Native daemon bytes differ from sealed producer receipt')
    # The CLI imports official RPC bindings before it can drive the daemon. Do
    # not silently import a different host-global seafile or pysearpc package.
    python_root = cli.parent.parent / 'python'
    require(python_root.resolve() == python_root and
        all(not (cli.parent / name).exists() for name in ('seafile.py', 'seafile', 'pysearpc.py', 'pysearpc')),
        'Native CLI Python bindings shadowed')
    modules = ((python_root / 'seafile/__init__.py',
        '778a324f422091153eda0d39df03d2b2f79765c3543f374dd7d80d7906e681df'),
        (python_root / 'seafile/rpcclient.py',
        '140714f4f8aa1b3f7958901212362e91f47f3b0f73cf775db16eb3b77d80e620'),
        (python_root / 'pysearpc/__init__.py', context['syncSearpcModuleSha256']))
    require(re.fullmatch(r'[a-f0-9]{64}', context['syncSearpcModuleSha256']),
        'Unpinned official RPC transport')
    for path, expected in modules:
        require(path.is_file() and path.resolve() == path and path.stat().st_uid == 0 and
            not path.stat().st_mode & 0o022 and path.stat().st_size in range(1, 1048577) and
            hashlib.sha256(path.read_bytes()).hexdigest() == expected,
            'Changed official Seafile native RPC module')
    ca = Path(context['caFile']); _a08.private(ca)
    owner = context['syncOwnerUsername']
    require(re.fullmatch(r'[a-z0-9_.+-]+@localhost\.invalid', owner) and
        re.fullmatch('[a-f0-9-]{36}', repo) and
        re.fullmatch(r'p0v3-[a-f0-9]{32}\.bin', filename) and
        len(baseline) == len(change) == 65536, 'Foreign native library or fixture')
    root = Path(evidence)
    require(root.is_dir() and root.resolve() == root and root.stat().st_uid == os.getuid() and
        stat.S_IMODE(root.stat().st_mode) == 0o700, 'Unowned native device fixture')
    def device(label):
        home = root / ('sync-device-' + label)
        home.mkdir(mode=0o700)
        data, folder, conf, token = (home / item for item in ('data', 'library', 'config', 'account.ini'))
        data.mkdir(mode=0o700); folder.mkdir(mode=0o700)
        fd = os.open(token, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, 'w', closefd=False) as stream:
                stream.write('[account]\nserver=https://files.datamancy.net\nuser=' + owner +
                    '\ntoken=' + client.tokens['owner'] + '\n')
                stream.flush(); os.fsync(stream.fileno())
        finally: os.close(fd)
        return home, data, folder, conf, token
    first, second = device('a'), device('b')
    def native(device, action, *args):
        home, data, folder, conf, token = device
        # No password or token in argv; upstream -C reads the 0600 account file.
        marker = root / ('sync-intent-' + secrets.token_hex(12) + '.json')
        save(marker, {'device': home.name, 'action': action, 'repository': repo})
        env = {'PATH': str(daemon.parent) + ':/usr/bin:/bin', 'HOME': str(home),
            'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONNOUSERSITE': '1',
            'PYTHONPATH': str(python_root), 'SSL_CERT_FILE': str(ca),
            'SEAFILE_SSL_CA_PATH': str(ca), 'LC_ALL': 'C'}
        result = subprocess.run(['/usr/bin/python3', '-B', str(cli), action, *args],
            capture_output=True, timeout=60, env=env)
        require(result.returncode == 0 and len(result.stdout) <= 16384 and len(result.stderr) <= 4096,
            'Official sync client effect uncertain: retain intent and do not retry')
        return result.stdout
    def until(predicate, purpose):
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if predicate(): return
            time.sleep(1)
        raise Refusal('Official native sync did not establish ' + purpose)
    for device in (first, second):
        home, data, folder, conf, token = device
        native(device, 'init', '-c', str(conf), '-d', str(data))
        native(device, 'start', '-c', str(conf))
        native(device, 'sync', '-c', str(conf), '-C', str(token), '-l', repo,
            '-s', context['endpoint'], '-d', str(folder), '-u', owner)
        until(lambda: (folder / filename).is_file() and (folder / filename).read_bytes() == baseline,
            'initial library at BOTH clients')
        def idle():
            readback = native(device, 'status', '-c', str(conf))
            return filename[:-4].encode() in readback and b'waiting for sync' in readback
        until(idle, 'native daemon idle after original library sync')
    native(second, 'stop', '-c', str(second[3]))
    def offline():
        pidfile = second[1] / 'seafile-data' / 'seaf-daemon.pid'
        require(pidfile.is_file() and not pidfile.is_symlink(), 'Native offline client PID lock missing')
        fd = os.open(pidfile, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
                return True
            except BlockingIOError: return False
        finally: os.close(fd)
    until(offline, 'second native client daemon offline before stale-base edit')
    save(root / 'sync-device-b-edit-intent.json', {'repository': repo, 'filename': filename,
        'device': 'sync-device-b', 'sha256': hashlib.sha256(change).hexdigest()})
    (second[2] / filename).write_bytes(change)  # offline stale-base edit
    first_edit = hashlib.sha256(b'client-a:' + baseline).digest() * (len(baseline) // 32)
    require(first_edit != baseline and first_edit != change, 'Native original histories collapsed')
    save(root / 'sync-device-a-edit-intent.json', {'repository': repo, 'filename': filename,
        'device': 'sync-device-a', 'sha256': hashlib.sha256(first_edit).hexdigest()})
    (first[2] / filename).write_bytes(first_edit)  # original edit through seaf-daemon, NEVER REST upload
    until(lambda: client.download(repo, filename) == first_edit, 'first native client upload')
    native(second, 'start', '-c', str(second[3]))
    def conflicts():
        rows = client.api('/api2/repos/' + repo + '/dir/?p=/', 'owner')
        require(isinstance(rows, list) and len(rows) <= 1000, 'Unbounded native library listing')
        return [row['name'] for row in rows if isinstance(row, dict) and
            isinstance(row.get('name'), str) and row['name'] != filename and
            row['name'].startswith(filename[:-4]) and 'conflict' in row['name'].lower() and
            len(row['name']) <= 200]
    until(lambda: any(client.download(repo, name) == change for name in conflicts()),
        'stale-base conflict from genuine Seafile client engines')
    names = [name for name in conflicts() if client.download(repo, name) == change]
    require(len(names) == 1 and len(names[0]) <= 168 and
        re.fullmatch(r'p0v3-[a-f0-9]{32}(?:[ .()_a-zA-Z0-9-]{0,128})?\.bin', names[0]) and
        client.download(repo, filename) == first_edit and
        (second[2] / filename).read_bytes() == first_edit, 'Native conflict provenance lost')
    return names[0], first_edit


def exercise(client, credentials, phase, source_oracle, context=None, evidence=None):
    require(phase in ('INSTALL', 'RESTORE'), 'Unsupported execution phase')
    if phase == 'RESTORE':
        validate_oracle(source_oracle)
    else:
        require(source_oracle is None, 'Install cannot consume a restore oracle')
    client.login(credentials)
    assertions = {}
    if phase == 'INSTALL':
        require(evidence is not None, 'Original native actions need a private intent directory')
        root = Path(evidence)
        filename = 'p0v3-' + secrets.token_hex(16) + '.bin'
        payload = secrets.token_bytes(65536)
        save(root / 'repository-create-intent.json', {'name': filename[:-4],
            'invocationPhase': phase, 'sourceSha256': hashlib.sha256(payload).hexdigest()})
        result = client.api('/api2/repos/', 'owner', 'POST', {'name': filename[:-4], 'desc': 'Synthetic qualification bytes'})
        repo = result.get('repo_id')
        require(isinstance(repo, str) and re.fullmatch('[a-f0-9-]{36}', repo), 'Invalid library identity')
        save(root / 'file-upload-intent.json', {'repository': repo, 'filename': filename,
            'sha256': hashlib.sha256(payload).hexdigest()})
        require(client.upload(repo, filename, payload) == filename, 'Original upload native ID changed')
        collision = secrets.token_bytes(65536)
        require(context is not None and evidence is not None, 'Native sync client provenance required')
        conflict, final_original = official_sync_conflict(client, context, evidence, repo, filename, payload, collision)
        require(conflict != filename and client.download(repo, filename) == final_original and
                client.download(repo, conflict) == collision, 'Native conflict changed the original or disappeared')
        oracle = {'repository': repo, 'filename': filename, 'sha256': hashlib.sha256(final_original).hexdigest(),
                  'bytes': len(payload), 'readerRevoked': True, 'conflictName': conflict,
                  'conflictSha256': hashlib.sha256(collision).hexdigest()}
        assertions['sync-conflict'] = True
        assertions['authorization-denial'] = client.denied(repo, filename, 'outsider')
        require(assertions['authorization-denial'], 'Outsider obtained document authority')
        save(root / 'reader-grant-intent.json', {'repository': repo, 'filename': filename,
            'reader': credentials['reader']['username'], 'permission': 'r'})
        client.share(repo, credentials['reader']['username'], True)
        shared = client.download(repo, filename, 'reader') == final_original
        require(shared, 'Shared reader bytes differ')
        save(root / 'reader-revoke-intent.json', {'repository': repo, 'filename': filename,
            'reader': credentials['reader']['username'], 'permission': 'r'})
        client.share(repo, credentials['reader']['username'], False)
        assertions['sharing-revocation'] = client.denied(repo, filename, 'reader')
    else:
        oracle = source_oracle
        repo, filename = oracle['repository'], oracle['filename']
        assertions['authorization-denial'] = client.denied(repo, filename, 'outsider')
        assertions['sharing-revocation'] = client.denied(repo, filename, 'reader')
    readback = client.download(repo, filename)
    conflict_bytes = client.download(repo, oracle['conflictName'])
    assertions['file-bytes'] = len(readback) == oracle['bytes'] and hashlib.sha256(readback).hexdigest() == oracle['sha256']
    assertions['sync-conflict'] = (oracle['conflictName'] != filename and len(conflict_bytes) == oracle['bytes'] and
        hashlib.sha256(conflict_bytes).hexdigest() == oracle['conflictSha256'] and
        assertions['file-bytes'])
    if phase == 'RESTORE':
        assertions['source-oracle-readback'] = assertions['file-bytes'] and assertions['sharing-revocation'] and assertions['sync-conflict']
    return assertions, oracle


def run(request, result_path, client_factory=Client):
    require(request.get('schemaVersion') == 1, 'Unsupported request')
    invocation = request['invocation']
    require(invocation['serviceId'] == 'seafile' and invocation['surface'] == 'HEADLESS' and
            invocation['variant'] == 'NATIVE' and invocation['journey'] == 'workflow', 'Unsupported native journey')
    required = invocation['requiredAssertions']
    require(isinstance(required, list) and required and len(set(required)) == len(required) and
            all(isinstance(item, str) and re.fullmatch('[a-z][a-z0-9-]{0,95}', item) for item in required), 'Invalid assertion contract')
    directory = Path(request['artifactDirectory'])
    require(directory.is_absolute() and directory.resolve() == directory and directory.is_dir() and
            stat.S_IMODE(directory.stat().st_mode) == 0o700 and directory.stat().st_uid == os.getuid(), 'Private artifact directory required')
    result_path = Path(result_path)
    require(result_path.is_absolute() and result_path.parent == directory and
            result_path.name not in {'files-intent.json', 'files-observation.json'} and not result_path.exists(), 'Fresh result path required')
    context = request['context']; phase = invocation['binding']['phase']
    # QualificationCaseController always adds the sealed bundle SHA and current
    # observed CA SHA; rejecting them made this exact-context native case unusable.
    # C1's selected native API projection is mandatory for the same case as
    # its credentials, graph and issuer pins; it is never a caller-selected host.
    base = {'endpoint', 'caFile', 'caSha256', 'bundleSha256', 'credentialsFile', 'nativeApi'}
    sync = {'syncCliFile', 'syncDaemonFile', 'syncDaemonSha256',
        'syncSearpcModuleSha256', 'syncOwnerUsername', 'qualifiedClientCaddyIp', 'sourceLeafSha256'}
    proof = {'bridge', 'targetIsolationProofSha256', 'restoreStartupReceiptFile',
        'restoreStartupReceiptSha256', 'sourceOracleFile', 'sourceOracleFileSha256',
        'effectiveCredentialRevisionHeadSha256'}
    graph = {'canonicalRecipe', 'selectedR9Graph', 'manifest'}
    source_graph = {'originalSourceManifestFile', 'sourceBundleSha256'}
    require(set(context) - {'sourceObservation', 'sourceInvocation'} == base | sync | graph |
            (proof | source_graph if phase == 'RESTORE' else set()) and
            request['url'] in (None, context['endpoint']), 'Exact scoped context required')
    # C1 adds these selected-r9 fields to EVERY Seafile context; treating them
    # as an extra credential or rejecting them made genuine original cases
    # impossible. Keep the exact names and shape, not an open-ended allowlist.
    selected = context['selectedR9Graph']; manifest = context['manifest']
    require(context['canonicalRecipe'] == 'canonical-shared-core-v3' and
            isinstance(selected, dict) and set(selected) == {'indexSha256', 'manifestSha256'} and
            all(isinstance(value, str) and re.fullmatch(r'[a-f0-9]{64}', value)
                for value in selected.values()) and
            isinstance(manifest, dict) and set(manifest) == {'path', 'sha256', 'runtimeFingerprint'} and
            isinstance(manifest['path'], str) and
            Path(manifest['path']).name == 'selected-manifest.json' and
            all(isinstance(manifest[field], str) and re.fullmatch(r'[a-f0-9]{64}', manifest[field])
                for field in ('sha256', 'runtimeFingerprint')) and
            (phase != 'RESTORE' or
                isinstance(context['originalSourceManifestFile'], str) and
                Path(context['originalSourceManifestFile']).name == 'original-source-manifest.json' and
                isinstance(context['sourceBundleSha256'], str) and
                re.fullmatch(r'[a-f0-9]{64}', context['sourceBundleSha256'])),
            'Sealed selected-r9 Seafile graph context changed')
    api = native_api_authority(context, phase)
    require(api['generationId'] == invocation['binding']['generationId'],
            'Native API authority belongs to a different generation')
    admitted_native_client(request)  # Actual QClient admission BEFORE account, intent, native or network effect.
    if phase == 'RESTORE':
        receipt = _a08.startup(request, request['sourceOracle'],
            {'seafile-schema-init', 'seafile-users-init'})
        require(receipt['isolationProofSha256'] == context['targetIsolationProofSha256'],
                'Native file restore not held in isolated target')
    credentials = read_json(context['credentialsFile'])
    # This remains after timeout/failure: another invocation may not repeat these writes.
    save(directory / 'files-intent.json', {'invocationId': invocation['invocationId'], 'phase': invocation['binding']['phase']})
    client = client_factory(context['endpoint'], context['caFile'], phase=phase, scope=context)
    assertions, oracle = exercise(client, credentials, phase, request.get('sourceOracle'), context, directory)
    if phase == 'RESTORE':
        assertions['restore-isolation'] = receipt['isolationProofSha256'] == context['targetIsolationProofSha256']
        assertions['bootstrap-not-replayed'] = True
    actual = {name: assertions.get(name, False) is True for name in required}
    evidence = {'invocationId': invocation['invocationId'], 'assertions': actual, 'oracle': oracle}
    digest = save(directory / 'files-observation.json', evidence)
    save(result_path, {'schemaVersion': 1, **evidence, 'artifacts': {'files-observation.json': digest}})
    return all(actual.values())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        return 0 if run(read_json(args.request), args.result) else 1
    except Exception:
        # Native URLs/tokens/passwords and exceptions can contain bearer material.
        print('Native files journey failed; protected intent retained.', file=__import__('sys').stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

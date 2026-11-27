#!/usr/bin/python3
"""Fixed, one-use A13 native controller transport and private observability oracle custody.

Private adapters use one fixed-action owner spool and reopen case-local original-byte
projections. No controller CLI, generation mounts, raw host socket, arbitrary command,
generic proxy, CA disable, secret on argv/stdout, or RESTORE POST. Public native clients
remain real original-host HTTPS inside their admitted QClient.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
import ssl
from native_control import NativeCaseControl
import native_projection

SHA = re.compile(r'[a-f0-9]{64}\Z')
SLUG = re.compile(r'[a-z][a-z0-9-]{0,95}\Z')
PRODUCTS = frozenset({'alertmanager', 'alloy', 'grafana', 'loki', 'prometheus', 'node-exporter'})
PUBLIC = frozenset({'alertmanager', 'grafana', 'prometheus'})
PRIVATE = PRODUCTS - PUBLIC
HOST = {'alertmanager': 'alerts.datamancy.net', 'grafana': 'grafana.datamancy.net',
        'prometheus': 'metrics.datamancy.net'}
FIXED = {
    'alertmanager': ('caddy', frozenset({'GET', 'POST'}),
        ('/api/v2/status', '/api/v2/alerts', '/api/v2/silences', '/api/v2/silence')),
    'alloy': ('alloy', frozenset({'GET', 'POST'}), ('/loki/api/v1/push', '/loki/api/v1/query_range')),
    'grafana': ('caddy', frozenset({'GET', 'POST'}), ('/api/datasources', '/api/dashboards/',
        '/api/org/users', '/api/admin/users', '/api/users/lookup')),
    'loki': ('loki', frozenset({'GET'}), ('/loki/api/v1/query_range',)),
    'prometheus': ('caddy', frozenset({'GET'}), ('/api/v1/query', '/api/v1/query_range', '/api/v1/rules', '/api/v1/alerts')),
    'node-exporter': ('node', frozenset({'GET'}), ('/metrics',)),
}


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private(path, maximum=1048576, minimum=1):
    path = Path(path)
    entry = path.lstat()
    need(path.is_absolute() and path == path.resolve() and stat.S_ISREG(entry.st_mode) and
         stat.S_IMODE(entry.st_mode) == 0o600 and entry.st_uid == os.getuid() and entry.st_nlink == 1 and
         minimum <= entry.st_size <= maximum, 'Unsafe A11 private source or typed native input')
    return path.read_bytes()


def private_directory(path):
    path = Path(path)
    entry = path.lstat()
    need(path.is_absolute() and path == path.resolve() and stat.S_ISDIR(entry.st_mode) and
         stat.S_IMODE(entry.st_mode) == 0o700 and entry.st_uid == os.getuid(),
         'Unowned native operation directory')
    return path


def save_bytes(path, data):
    need(isinstance(data, bytes) and 0 < len(data) <= 1048576, 'Oversized native operation input')
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return digest(data)


def save_json(path, data):
    return save_bytes(path, (json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode())


def load_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, 'Duplicate A11 native JSON key')
            result[key] = value
        return result
    return json.loads(private(path), object_pairs_hook=unique)


def activation(path, expected_sha):
    need(isinstance(expected_sha, str) and SHA.fullmatch(expected_sha) and
         digest(private(path)) == expected_sha, 'Changed generation-bound native credential/body')
    return {'path': str(path), 'sha256': expected_sha}


def private_action(service, tag, method, unauthorized):
    """Fixed local call-site mapping; no method/path/body/tag crosses the owner wire."""
    actions = {
        ('alloy', 'owned-source-log-push', 'POST', False): 'APPEND_LOG',
        ('alloy', 'foreign-source-denial', 'GET', True): 'DENY_NETWORK',
        ('loki', 'original-stream-readback', 'GET', False): 'READ_LOG',
        ('loki', 'unprivileged-network-denial', 'GET', True): 'DENY_NETWORK',
        ('node-exporter', 'original-textfile-scrape', 'GET', False): 'SCRAPE',
        ('node-exporter', 'foreign-client-mtls-denial', 'GET', True): 'DENY_MTLS',
    }
    if service == 'alloy' and method == 'GET' and not unauthorized and re.fullmatch(r'owned-log-readback-[0-7]', tag):
        return {'action': 'READ_LOG', 'attempt': int(tag[-1])}
    need((service, tag, method, unauthorized) in actions, 'No fixed private observability action')
    return {'action': actions[(service, tag, method, unauthorized)]}


class NativeQualificationTransport:
    def __init__(self, adapter_request):
        need(adapter_request.get('schemaVersion') == 1, 'Unknown A11 adapter request')
        self.invocation = adapter_request['invocation']
        self.context = adapter_request['context']
        self.phase = self.invocation['binding']['phase']
        self.service = self.invocation['serviceId']
        need(self.service in PRODUCTS and self.phase in ('INSTALL', 'RESTORE') and
             self.invocation['surface'] == 'HEADLESS' and self.invocation['variant'] == 'NATIVE' and
             SLUG.fullmatch(self.invocation['invocationId']), 'Foreign A11 native request')
        self.case = private_directory(adapter_request['artifactDirectory'])
        self.case_intent_sha = digest(private(self.case / 'intent.json'))
        need('caseIntentSha256' not in self.context and 'caseClaimSha256' not in self.context and
             'qualifiedClientGateSha256' not in self.context and
             SHA.fullmatch(self.case_intent_sha),
             'Case context must not contain a circular post-intent authority claim')
        self.claim_sha = None
        generation = self.invocation['binding']['generationId']
        need(re.fullmatch(r'q-[a-f0-9]{12}', generation), 'Foreign canonical generation')
        # This is a DTO path comparison only: private adapters NEVER open the generation.
        self.generation = Path('/mnt/media/p0-v3/release-generations') / generation
        self.root = None; self.targets = None; self.control = None
        if self.service in PRIVATE:
            self.claim_sha = os.environ.get('P0V3_NATIVE_CASE_CLAIM_SHA256')
            need(isinstance(self.claim_sha, str) and SHA.fullmatch(self.claim_sha),
                 'Controller must inject a post-intent native case claim outside context')
            need(os.environ.get('P0V3_CASE_ARTIFACT_DIR') == str(self.case) and self.case != Path('/case') and
                 load_json(self.case / 'context.json') == self.context and
                 load_json(self.case / 'intent.json')['invocationId'] == self.invocation['invocationId'],
                 'Original host-native case context changed')
            self.control = NativeCaseControl(self.case, self.invocation['invocationId'])
            need(self.control.gate['mode'] == ('HOST_NATIVE' if self.service == 'node-exporter' else
                 'HOST_NATIVE_WITH_DENIAL_PROBE'), 'Wrong private observability execution mode')
            self.root = self.generation / 'native-qualification' / self.invocation['invocationId']
            self.targets = self.context['nativeTargets']
            need(set(self.targets) == ({'alloy', 'loki'} if self.service == 'alloy' else {self.service}),
                 'Only the selected private target and fixed Alloy read edge are permitted')
            for service, target in self.targets.items():
                process = FIXED[service][0]
                need(set(target) == {'targetMemberName', 'targetFingerprint', 'processId'} and
                     target['processId'] == process and SHA.fullmatch(target['targetFingerprint']) and
                     target['targetMemberName'].startswith(self.generation.name + '-') and
                     SLUG.fullmatch(target['targetMemberName']), 'Foreign private native member/process')
        else:
            gate_file = self.case / 'qualification-client-gate.json'
            gate_bytes = private(gate_file)
            gate = json.loads(gate_bytes)
            need(os.environ.get('P0V3_QCLIENT_INVOCATION_ID') == self.invocation['invocationId'] and
                 SHA.fullmatch(os.environ.get('P0V3_QCLIENT_GATE_SHA256', '')) and
                 digest(gate_bytes) == os.environ.get('P0V3_QCLIENT_GATE_SHA256') and
                 gate['invocationId'] == self.invocation['invocationId'] and
                 gate['nativeContainerId'] == os.environ.get('P0V3_QCLIENT_CONTAINER_ID') and
                 SHA.fullmatch(gate['nativeContainerId']) and SHA.fullmatch(gate['requestSha256']) and
                 SHA.fullmatch(gate['policySha256']) and
                 self.context['origin'] == 'https://' + HOST[self.service] + '/' and
                 SHA.fullmatch(self.context['sourceLeafSha256']),
                 'Public native adapter must execute inside A13 exact-host qualified client')
            self.public_ca = activation(self.context['caFile'], self.context['caSha256'])

    def request(self, service, tag, method, path, body=None, unauthorized=False, principal='OWNER', expect_denied=False):
        need(service == self.service and SLUG.fullmatch(tag) and method in FIXED[service][1] and
             isinstance(path, str) and any(path == prefix or
                 path.startswith(prefix + '/') or path.startswith(prefix + '?') for prefix in FIXED[service][2]) and
             '..' not in path and '\\' not in path and '#' not in path and '%2f' not in path.lower(),
             'Foreign native method, path, case or product')
        if service == 'alertmanager':
            need((path == '/api/v2/status' and method == 'GET' and body is None) or
                 (path in ('/api/v2/alerts',
                     '/api/v2/alerts?active=true&silenced=true&inhibited=true&unprocessed=true') and
                  method == 'GET' and body is None) or
                 (path == '/api/v2/alerts' and method == 'POST' and body is not None) or
                 (path == '/api/v2/silences' and method == 'POST' and body is not None) or
                 (method == 'GET' and body is None and
                  re.fullmatch(r'/api/v2/silence/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',path)),
                 'Only fixed original alert, config and durable silence operations admitted')
        if self.phase == 'RESTORE':
            need(method == 'GET' and body is None and
                 SHA.fullmatch(self.context['sourceStoppedProofSha256']) and
                 SHA.fullmatch(self.context['targetIsolationProofSha256']),
                 'Restored observability may only read the original stopped source')
        if service in PUBLIC:
            return self._public(tag, method, path, body, unauthorized, principal, expect_denied)
        need(principal == 'OWNER' and not expect_denied and (method == 'POST') == (body is not None),
             'Private native endpoint has no arbitrary HTTP identity or absent append body')
        action = private_action(service, tag, method, unauthorized)
        operation = 'nq-' + digest((self.invocation['invocationId'] + '\n' + service + '\n' + tag).encode())[:12]
        response_path = self.root / (operation + '.response')
        body_ref = None
        if body is not None:
            need(self.phase == 'INSTALL' and method == 'POST' and service == 'alloy',
                 'Only original source synthetic fixture can write')
            body_file = self.root / (operation + '.body.json')
            body_sha = digest(json.dumps(body, sort_keys=True,
                separators=(',', ':'), allow_nan=False).encode())
            body_ref = {'path': str(body_file), 'sha256': body_sha}
        if service == 'alloy':
            need((method == 'POST' and path == '/loki/api/v1/push') or
                 (method == 'GET' and path.startswith('/loki/api/v1/query_range?')),
                 'Alloy may only push once and read exact Loki original query')
        target = self.targets['loki' if service == 'alloy' and method == 'GET' else service]
        assertion = 'AUTH_DENIAL' if unauthorized else 'POSITIVE'
        if unauthorized and service == 'node-exporter':
            assertion = 'TLS_CLIENT_DENIAL'  # Actual target mTLS handshake refusal, never fake HTTP401.
        if unauthorized and service in {'alloy', 'loki'}:
            assertion = 'PRIVATE_NETWORK_DENIAL'  # Actual QClient outer nft counter drop, not a policy Boolean.
        mode = 'NONE'
        authorization = None
        tls = self.context['nodeTls'] if service == 'node-exporter' else None
        def pin(path, sha):
            need(isinstance(path, str) and Path(path).is_absolute() and SHA.fullmatch(sha),
                 'Foreign nonsecret original input pin')
            return {'path': path, 'sha256': sha}
        ca = pin(tls['caFile'], tls['caSha256']) if tls else None
        cert = pin(tls['clientCertFile'], tls['clientCertSha256']) if tls and not unauthorized else None
        key = pin(tls['clientKeyFile'], tls['clientKeySha256']) if tls and not unauthorized else None
        # Only the owner reads these protected inputs. Compare raw-file and inner-proof
        # digests separately; neither is the outer spool request digest.
        stopped = pin(self.context['sourceStoppedResultFile'],
                      self.context['sourceStoppedResultSha256']) if self.phase == 'RESTORE' else None
        bound = {'operation': operation, 'generationId': self.generation.name,
                 'targetMemberName': target['targetMemberName'], 'targetFingerprint': target['targetFingerprint'],
                 'invocationId': self.invocation['invocationId'], 'caseDirectory': str(self.case),
                 'caseIntentSha256': self.case_intent_sha, 'caseClaimSha256': self.claim_sha,
                 'phase': self.phase, 'serviceId': service, 'processId': target['processId'],
                 'method': method, 'path': path, 'assertion': assertion,
                 'authorizationMode': mode, 'authorization': authorization,
                 'body': body_ref, 'ca': ca, 'clientCert': cert, 'clientKey': key,
                 'originalLeafSha256': tls['serverLeafSha256'] if tls else None,
                 'sourceStopped': stopped,
                 'sourceStoppedProofSha256': self.context['sourceStoppedProofSha256'] if stopped else None,
                 'responseFile': str(response_path)}
        projection = self.control.call('OBSERVABILITY', action)
        wire, result, response_bytes = native_projection.originals(self.case, operation, projection)
        need(wire == bound and set(result) == {'operation', 'invocationId', 'caseClaimSha256',
             'targetFingerprint', 'serviceId', 'processId', 'targetContainerId', 'targetPid',
             'targetNetnsInode', 'clientPid', 'requestSha256', 'status', 'responseKind',
             'serverLeafSha256', 'responseFile', 'responseSha256'}, 'Original native DTO or action changed')
        request_sha = projection['nativeRequest']['sha256']
        need(result['operation'] == operation and result['invocationId'] == self.invocation['invocationId'] and
             result['caseClaimSha256'] == self.claim_sha and
             result['targetFingerprint'] == target['targetFingerprint'] and
             result['serviceId'] == service and result['processId'] == target['processId'] and
             all(type(result[field]) is int and result[field] > 1 for field in
                 ('targetPid', 'targetNetnsInode', 'clientPid')) and type(result['status']) is int and
             re.fullmatch(r'[a-f0-9]{64}', result['targetContainerId']) and
             result['requestSha256'] == request_sha and result['responseFile'] == str(response_path) and
             SHA.fullmatch(result['responseSha256']), 'Native result did not bind actual operation/target')
        if service == 'node-exporter' and assertion == 'POSITIVE':
            need(result['serverLeafSha256'] == tls['serverLeafSha256'],
                 'Observed positive native node TLS leaf differs from original identity')
        if assertion == 'PRIVATE_NETWORK_DENIAL':
            need(result['status'] == 0 and result['responseKind'] == 'NETWORK_DENIAL',
                 'Foreign QClient reached an unauthenticated private provider')
            refused = native_projection.document(response_bytes)
            client = self.control.gate['client']
            need(refused['targetContainerId'] == result['targetContainerId'] and
                 refused['targetPid'] == result['targetPid'] and
                 refused['targetNetnsInode'] == result['targetNetnsInode'] and
                 refused['caseClaimSha256'] == self.claim_sha and
                 refused['requestSha256'] == request_sha and
                 refused['qclientContainerId'] == client['containerId'] and
                 refused['qclientNetnsInode'] == client['netnsInode'] != result['targetNetnsInode'] and
                 refused['qclientContainerId'] != result['targetContainerId'] and
                 type(refused['dropCounterAfter']) is int and type(refused['dropCounterBefore']) is int and
                 refused['dropCounterAfter'] > refused['dropCounterBefore'] >= 0 and
                 refused['connectFailed'] is True,
                 'No actual denied client socket and increasing outer nft counter')
            return 0, refused
        if assertion == 'TLS_CLIENT_DENIAL':
            need(result['status'] == 0 and result['responseKind'] == 'TLS_ALERT',
                 'Invalid mTLS client unexpectedly reached exporter HTTP')
            alert = native_projection.document(response_bytes)
            need(alert['targetContainerId'] == result['targetContainerId'] and
                 alert['targetPid'] == result['targetPid'] and
                 alert['targetNetnsInode'] == result['targetNetnsInode'] and
                 alert['caseClaimSha256'] == self.claim_sha and
                 alert['operationId'] == operation and alert['clientCertificateSupplied'] is False and
                 alert['path'] == '/metrics' and
                 alert['alertCode'] in ('certificate_required', 'bad_certificate', 'handshake_failure') and
                 alert['expectedServerLeafSha256'] == tls['serverLeafSha256'],
                 'No genuine target-local node mTLS rejection or pinned positive-leaf correlation')
            return 0, alert
        need(result['responseKind'] == 'HTTP', 'Native response was not actual HTTP')
        data = response_bytes
        need(digest(data) == result['responseSha256'] and
             (result['status'] in (401, 403) if unauthorized else 200 <= result['status'] < 300),
             'Native product rejected or changed actual response')
        if service == 'node-exporter':
            need(data != b'', 'Exporter cannot return an empty actual metrics exposition')
            return result['status'], data.decode('utf-8', errors='strict')
        if data == b'':
            need(method == 'POST' and not unauthorized, 'Read-only native query lost actual JSON')
            return result['status'], None
        try:
            return result['status'], json.loads(data)
        except (ValueError, UnicodeError):
            need(unauthorized, 'Expected actual product JSON, not generic HTTP success')
            return result['status'], {}

    def _public(self, tag, method, path, body, unauthorized, principal, expect_denied):
        """Actual HTTPS only inside the A13 QClient netns, through Caddy + Keykeeper.

        The controller-gated client has narrowly scoped nft, original hostname and CA;
        this routine is never used for private Alloy/Loki/node or from a host shell.
        """
        need(self.service in PUBLIC and os.environ.get('P0V3_QCLIENT_INVOCATION_ID') ==
             self.invocation['invocationId'] and principal in ('OWNER', 'VIEWER') and
             (principal == 'OWNER' or self.service == 'grafana'),
             'Public original Host request left qualified client or selected foreign principal')
        if body is not None:
            need(self.phase == 'INSTALL' and method == 'POST' and self.service in {'alertmanager', 'grafana'},
                 'No public write outside original synthetic qualification')
        operation = 'a11-' + digest((self.invocation['invocationId'] + '\n' + self.service + '\n' + tag).encode())[:12]
        if method == 'POST':
            # A durable attempted-send record BEFORE any HTTP action, including negative
            # synthetic authorization. Lost ACK is uncertain; no second attempt is allowed.
            payload = json.dumps(body, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
            need(len(payload) <= 1048576, 'Oversized synthetic Alertmanager/Grafana input')
            save_json(self.case / (operation + '.intent.json'), {'serviceId': self.service, 'tag': tag,
                'phase': self.phase, 'bodySha256': digest(payload), 'unauthorized': unauthorized})
        else:
            payload = None
        headers = {'Accept': 'application/json', 'Host': HOST[self.service]}
        if payload is not None:
            headers['Content-Type'] = 'application/json'
        if not unauthorized:
            mode = self.context['authorizationMode']
            need(mode == ('BASIC' if self.service == 'grafana' else 'BEARER'),
                 'Exact public principal credential mode required')
            credential_path = self.context['authorizationFile'] if principal == 'OWNER' else self.context['viewerAuthorizationFile']
            credential_sha = self.context['authorizationSha256'] if principal == 'OWNER' else self.context['viewerAuthorizationSha256']
            raw = private(credential_path, 2048)
            need(digest(raw) == credential_sha,
                 'Original public principal credential changed')
            if mode == 'BASIC':
                if principal == 'OWNER':
                    source = raw.decode('ascii')
                    lines = [line.split('=', 1) for line in source.splitlines()]
                    need(all(len(line) == 2 and line[0].startswith('GF_') for line in lines) and
                         len({line[0] for line in lines}) == len(lines),
                         'Changed original Grafana administrator environment')
                    env = dict(lines)
                    account = {'username': env['GF_SECURITY_ADMIN_USER'],
                               'password': env['GF_SECURITY_ADMIN_PASSWORD']}
                else:
                    account = json.loads(raw)
                need((set(account) == {'username', 'password'} if principal == 'OWNER' else
                      set(account) == {'username', 'email', 'password'}) and
                     re.fullmatch(r'[a-z][a-z0-9_.-]{2,45}', account['username']) and
                     re.fullmatch(r'[a-f0-9]{64}', account['password']) and
                     (principal == 'OWNER' or account['username'] == 'p0-observer' and
                      account['email'] == 'p0-observer@localhost.invalid'),
                     'Grafana original scoped principal was replaced')
                credentials = (account['username'] + ':' + account['password']).encode()
                headers['Authorization'] = 'Basic ' + base64.b64encode(credentials).decode('ascii')
            else:
                token = raw.decode('ascii').strip()
                need(re.fullmatch(r'[A-Za-z0-9._~-]{20,2048}', token) and raw.decode('ascii').strip() == token,
                     'Foreign Keykeeper original bearer')
                headers['Authorization'] = 'Bearer ' + token
        ssl_context = ssl.create_default_context(cadata=private(self.public_ca['path'], 65536).decode('ascii'))
        ssl_context.check_hostname = True
        ssl_context.verify_mode = ssl.CERT_REQUIRED
        connection = http.client.HTTPSConnection(HOST[self.service], 443, context=ssl_context, timeout=10)
        try:
            connection.request(method, path, body=payload, headers=headers)
            need(connection.sock is not None and
                 digest(connection.sock.getpeercert(binary_form=True)) == self.context['sourceLeafSha256'],
                 'Actual original Host/SNI certificate leaf changed')
            response = connection.getresponse()
            data = response.read(2097153)
            need(len(data) <= 2097152 and
                 (response.status in (401, 403) if unauthorized or expect_denied else 200 <= response.status < 300),
                 'Actual Caddy/Keykeeper native response missing or authorization bypassed')
            need(not 300 <= response.status < 400, 'Native product redirect cannot silently escape original host')
            if not data:
                need(method == 'POST' and not unauthorized or expect_denied,
                     'Original public query cannot have empty body')
                return response.status, None
            try:
                return response.status, json.loads(data)
            except ValueError:
                need(unauthorized or expect_denied, 'Public original product returned non-JSON success')
                return response.status, {}
        finally:
            connection.close()

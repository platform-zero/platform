#!/usr/bin/python3
"""Real, invocation-bound provider journeys. No service is started by importing this module.

Only the fixed canonical-v2 store is addressable. Credentials use private input files and
stdin, never argv/logs. INSTALL writes a unique synthetic fixture once. RESTORE only reads
that original oracle; uncertain writes/restarts fail without retry or cleanup.
"""
if not __debug__:
    raise SystemExit("Optimized Python refused before imports or effects")
import argparse
import base64
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import socket
import subprocess
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path('/mnt/media/p0-v3/runtime-deployments')
STORE = Path('/mnt/media/p0-v3/runtime-stores/canonical-v2')
CONFIG = ('[engine]\nlock_type = "file"\ntmp_dir = "/run/p0-v3-canonical-v2/libpod"\n'
          'static_dir = "/mnt/media/p0-v3/runtime-stores/canonical-v2/graph/libpod"\n'
          'volume_path = "/mnt/media/p0-v3/runtime-stores/canonical-v2/graph/volumes"\n'
          '[network]\ndefault_subnet = "10.204.0.0/24"\n'
          'default_subnet_pools = [{base = "10.203.0.0/16", size = 24}]\n')
ASSERTIONS = {
    'postgres': {'authorization-denial', 'transaction-commit', 'transaction-rollback', 'cross-database-denial'},
    'mariadb': {'authorization-denial', 'transaction-commit', 'transaction-rollback', 'cross-schema-denial'},
    'valkey': {'authorization-denial', 'durable-data', 'acl-denial', 'queue-lifecycle'},
    'memcached': {'authorization-denial', 'native-cache', 'ephemeral-restart-contract'},
    'ntfy': {'authenticated-delivery', 'authorization-denial', 'historical-message', 'expiry-semantics'},
}
RESTORE_ASSERTIONS = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def decode(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'duplicate JSON key')
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=unique)


def private(path):
    path = Path(path)
    st = path.lstat()
    require(path.is_absolute() and path == path.resolve() and stat.S_ISREG(st.st_mode)
            and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1
            and st.st_uid in {0, os.getuid()} and 0 < st.st_size <= 4 * 1024 * 1024, 'unsafe private input')
    return path.read_bytes()


def identifier(value):
    require(isinstance(value, str) and re.fullmatch(r'[a-z][a-z0-9_]{0,62}', value), 'unsafe SQL identity')
    return value


def save(path, value):
    data = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return digest(data)


class ProviderBackend:
    def __init__(self, context, invocation):
        self.context = context
        self.invocation = invocation
        self.target = invocation['serviceId']
        require(self.target in ASSERTIONS, 'unsupported provider target')
        if self.target in {'postgres', 'mariadb'}:
            require(identifier(context['username']) == 'qualification' and identifier(context['database']) == 'qualification',
                    'native SQL client must use its dedicated least-privilege principal/database')
            require(identifier(context['deniedDatabase']) != 'qualification', 'denial target equals authorized database')
        elif self.target == 'valkey':
            require(identifier(context['username']) == 'application', 'unowned Valkey principal')
        elif self.target == 'ntfy':
            require(identifier(context['username']) == 'publisher'
                    and identifier(context['expiryUsername']) == 'expiry', 'unowned ntfy publication principal')
        bundle_bytes = private(context['bundleFile'])
        require(digest(bundle_bytes) == context['bundleSha256'], 'generation bundle changed')
        bundle = decode(bundle_bytes)
        generation = invocation['binding']['generationId']
        require(re.fullmatch(r'q-[a-f0-9]{12}', generation), 'foreign generation')
        require(bundle['request']['id'] == generation and bundle['request'].get('store') == 'CANONICAL_V2', 'wrong generation/store')
        pins = [p for p in bundle['members'] if p['member']['name'] == context['member']]
        require(len(pins) == 1, 'foreign member')
        self.pin = pins[0]
        self.spec = self.pin['spec']
        self.name = self.spec['name']
        require(self.name.startswith(generation + '-') and re.fullmatch(r'q-[a-f0-9]{12}-[a-z][a-z0-9-]{0,23}', self.name), 'foreign member namespace')
        self.process = next(p for p in self.spec['processes'] if p['id'] == self.target)
        require(not self.process.get('oneShot', False), 'provider must be a daemon')
        self.container = 'p0v3-live-' + self.name + '-' + self.target
        self.bundle = bundle
        self.prefix = ['/usr/bin/sudo', '-n', '/usr/bin/podman', '--remote=false', '--module=' + str(STORE / 'containers.conf'),
                       '--root=' + str(STORE / 'graph'), '--runroot=/run/p0-v3-canonical-v2/store',
                       '--network-config-dir=' + str(STORE / 'networks')]
        for path, content in ((STORE / 'containers.conf', CONFIG), (STORE / 'ready', digest(CONFIG.encode()) + '\n')):
            st = path.lstat()
            require(path == path.resolve() and stat.S_ISREG(st.st_mode) and st.st_uid == 0
                    and stat.S_IMODE(st.st_mode) == 0o644 and st.st_nlink == 1
                    and path.read_text() == content, 'uninitialized canonical store')
        info = decode(self.call(['info', '--format', 'json']).stdout)
        require(info['store']['graphRoot'] == str(STORE / 'graph')
                and info['store']['runRoot'] == '/run/p0-v3-canonical-v2/store', 'foreign runtime store')

    def call(self, args, data=None, allow_failure=False):
        result = subprocess.run(self.prefix + args, input=data, capture_output=True, text=True, timeout=45,
                                env={'PATH': '/usr/bin:/bin', 'HOME': '/root', 'LC_ALL': 'C'})
        require(len(result.stdout) + len(result.stderr) <= 2 * 1024 * 1024, 'oversized native response')
        require(allow_failure or result.returncode == 0, 'native provider operation failed; effects uncertain, do not retry')
        return result

    def inspect(self, process):
        name = 'p0v3-live-' + self.name + '-' + process['id']
        values = decode(self.call(['inspect', name]).stdout)
        require(isinstance(values, list) and len(values) == 1, 'ambiguous runtime identity')
        observed = values[0]
        labels = observed['Config']['Labels']
        require(labels.get('io.p0v3.private-deployment') == self.name
                and labels.get('io.p0v3.runtime-fingerprint') == self.pin['runtimeFingerprint']
                and observed['Image'].removeprefix('sha256:') == process['imageId']
                and observed['State']['Status'] == 'running', 'runtime identity/state changed')
        networks = observed['NetworkSettings']['Networks']
        expected = {'p0v3-live-' + self.name + '-' + n for n in process.get('networks', ['net'])}
        require(set(networks) == expected and not observed['HostConfig'].get('PortBindings'), 'foreign/public provider network')
        return observed

    def observe(self):
        self.inspect(self.process)
        if self.invocation['binding']['phase'] != 'RESTORE':
            return
        require(all(not p.get('oneShot', False) for p in self.spec['processes']), 'restore contains initializer authority')
        expected = {'p0v3-live-' + self.name + '-' + p['id'] for p in self.spec['processes']}
        actual = self.call(['ps', '-a', '--filter', 'label=io.p0v3.private-deployment=' + self.name,
                            '--format', '{{.Names}}']).stdout.splitlines()
        require(len(actual) == len(expected) and set(actual) == expected, 'restore has extra/missing processes')
        for process in self.spec['processes']:
            self.inspect(process)
        for network in self.spec.get('networks', ['net']):
            name = 'p0v3-live-' + self.name + '-' + network
            observed = decode(self.call(['network', 'inspect', name]).stdout)[0]
            labels = observed.get('labels', observed.get('Labels', {}))
            require(observed.get('internal', observed.get('Internal')) is True
                    and labels.get('io.p0v3.private-deployment') == self.name
                    and labels.get('io.p0v3.runtime-fingerprint') == self.pin['runtimeFingerprint'], 'restore egress is not isolated')
        root = ROOT / self.name
        source = self.bundle.get('recoverySourceArchiveSha256')
        if source is None:
            receipt = self.bundle.get('recoverySourceKopia')
            require(isinstance(receipt, dict), 'missing authenticated import source')
            source = digest(json.dumps(receipt, separators=(',', ':'), ensure_ascii=False).encode())
        require(re.fullmatch(r'[a-f0-9]{64}', source or ''), 'invalid import source')
        marker = ('p0v3-native-volume-import-v1\n' + self.pin['runtimeFingerprint'] + '\n' + source + '\n').encode()
        require(private(root / 'runtime.import.complete') == marker and private(root / 'runtime.import.intent') == marker,
                'import completion/lineage changed')
        jobs = root / 'runtime.jobs'
        if jobs.exists():
            record = decode(private(jobs))
            require(record['fingerprint'] == self.pin['runtimeFingerprint'] and not record.get('started')
                    and not record.get('completed'), 'initializer replay detected')

    def client(self, argv, data='', password_env=None, allow_failure=False):
        if password_env:
            secret = private(self.context['credentialFile']).decode().strip()
            prefix = {'postgres': 'POSTGRES_QUALIFICATION_PASSWORD=',
                      'mariadb': 'MARIADB_QUALIFICATION_PASSWORD='}.get(self.target, '')
            if prefix and secret.startswith(prefix):
                secret = secret[len(prefix):]
            require(re.fullmatch(r'[a-f0-9]{64}', secret), 'provider credential must be one protected hex secret')
            # Secret is read from stdin in the child; neither command arguments nor evidence contain it.
            script = 'IFS= read -r P0V3_PASSWORD; export ' + password_env + '="$P0V3_PASSWORD"; '
            if self.target == 'postgres':
                script += 'export PGSSLMODE=verify-full PGSSLROOTCERT=/run/secrets/postgres-ca.pem; '
            script += 'exec ' + shlex.join(argv)
            return self.call(['exec', '-i', self.container, '/bin/sh', '-ec', script], secret + '\n' + data, allow_failure)
        return self.call(['exec', '-i', self.container] + argv, data, allow_failure)

    def sql(self, statement, database=None, allow_failure=False):
        database = identifier(database or self.context['database'])
        user = identifier(self.context['username'])
        if self.target == 'postgres':
            args = ['psql', '-X', '-qAt', '-v', 'ON_ERROR_STOP=1', '-v', 'VERBOSITY=sqlstate', '-h', 'postgres', '-U', user, '-d', database]
            return self.client(args, statement, 'PGPASSWORD', allow_failure)
        args = ['mariadb', '--no-defaults', '--batch', '--raw', '--skip-column-names', '--ssl-verify-server-cert',
                '--ssl-ca=/run/secrets/mariadb-ca.pem', '--host=mariadb', '--user=' + user, database]
        return self.client(args, statement, 'MYSQL_PWD', allow_failure)

    def cache(self, *args, allow_failure=False):
        return self.client(['valkey-cli', '--raw', '--user', identifier(self.context['username']), '-h', 'valkey'] + list(args),
                           password_env='REDISCLI_AUTH', allow_failure=allow_failure)

    def memcache(self, data):
        require(self.target == 'memcached', 'foreign cache client')
        network = 'p0v3-live-' + self.name + '-memcache-data'
        observed = decode(self.call(['network', 'inspect', '--verbose', network]).stdout)
        require(isinstance(observed, list) and len(observed) == 1, 'ambiguous memcache network')
        attached = observed[0].get('containers', observed[0].get('Containers'))
        require(isinstance(attached, dict) and {value['name'] for value in attached.values()} == {self.container},
                'unowned client attached to plaintext memcache network')
        return self.client(['/bin/sh', '-ec', 'exec nc -w 3 127.0.0.1 11211'], data).stdout.replace('\r\n', '\n')

    def notification(self, topic, payload=None, expiry=False, anonymous=False, subscriber=False):
        require(re.fullmatch(r'events-[a-z0-9_-]{1,48}', topic), 'unsafe notification topic')
        origin = self.context['origin']
        parsed = urllib.parse.urlsplit(origin)
        require(parsed.scheme == 'https' and parsed.hostname == 'notify.datamancy.net'
                and parsed.port is None and not parsed.username and not parsed.password
                and parsed.path in {'', '/'} and not parsed.query and not parsed.fragment,
                'exact approved HTTPS origin required')
        ca = private(self.context['caFile']).decode()
        tls = ssl.create_default_context(cadata=ca)
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                raise ValueError('notification redirect refused')
        bridge = self.context.get('bridge')
        if self.invocation['binding']['phase'] == 'RESTORE':
            require(isinstance(bridge, dict) and bridge.get('originalHost') == 'notify.datamancy.net'
                    and bridge.get('port') == 443 and bridge.get('caFile') == self.context['caFile']
                    and bridge.get('sourceStoppedProofSha256') != bridge.get('targetIsolationProofSha256')
                    and all(re.fullmatch(r'[a-f0-9]{64}', bridge.get(k, '')) for k in
                            ('sourceStoppedProofSha256', 'targetIsolationProofSha256'))
                    and re.fullmatch(r'[a-z][a-z0-9-]{0,39}', bridge.get('clientNetwork', '')),
                    'unbound restricted restored bridge')
            address = ipaddress.ip_address(bridge['address'])
            require(address.version == 4 and address.is_private and not address.is_loopback
                    and not address.is_link_local, 'bridge must be a generation-local private address')
            class ScopedConnection(http.client.HTTPSConnection):
                def connect(self):
                    raw = socket.create_connection((str(address), 443), self.timeout)
                    try:
                        self.sock = self._context.wrap_socket(raw, server_hostname='notify.datamancy.net')
                    except BaseException:
                        raw.close()
                        raise
            class ScopedHandler(urllib.request.HTTPSHandler):
                def https_open(self, request):
                    return self.do_open(lambda host, **kwargs: ScopedConnection(host, context=tls, **kwargs), request)
            transport = ScopedHandler()
        else:
            require(bridge is None, 'install may not redirect its original origin')
            transport = urllib.request.HTTPSHandler(context=tls)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), transport, NoRedirect())
        headers = {'Content-Type': 'text/plain; charset=utf-8'}
        require(not (subscriber and (expiry or anonymous)), 'conflicting notification identity')
        if not anonymous:
            username = identifier(self.context['subscriberUsername' if subscriber else 'expiryUsername' if expiry else 'username'])
            if subscriber:
                require(username == 'subscriber', 'unowned read-only notification principal')
            password = private(self.context['subscriberCredentialFile' if subscriber else 'expiryCredentialFile' if expiry else 'credentialFile']).decode().strip()
            require(re.fullmatch(r'[a-f0-9]{64}', password), 'invalid notification credential')
            headers['Authorization'] = 'Basic ' + base64.b64encode((username + ':' + password).encode()).decode()
        request = urllib.request.Request(origin.rstrip('/') + '/' + topic + ('/json?poll=1&since=all' if payload is None else ''),
            data=None if payload is None else payload.encode(), headers=headers, method='GET' if payload is None else 'POST')
        try:
            with opener.open(request, timeout=20) as response:
                data = response.read(1024 * 1024 + 1)
                require(len(data) <= 1024 * 1024, 'oversized notification response')
                return response.status, data.decode()
        except urllib.error.HTTPError as failure:
            return failure.code, ''

    def restart_memcache(self):
        require(self.target == 'memcached' and not self.process.get('volumes') and not self.process.get('oneShot'), 'not an ephemeral cache')
        before = self.inspect(self.process)
        self.call(['restart', '--time=10', self.container])
        after = self.inspect(self.process)
        require(before['Id'] == after['Id'] and before['State']['StartedAt'] != after['State']['StartedAt'], 'cache restart not observed')


def notification_journey(invocation_id, phase, source, backend):
    if phase == 'INSTALL':
        token = digest(invocation_id.encode())[:24]
        oracle = {'provider': 'ntfy', 'fixture': 'events-' + token, 'value': digest(('synthetic:' + invocation_id).encode())}
        status, body = backend.notification(oracle['fixture'], oracle['value'])
        require(status == 200, 'notification publish uncertain')
        posted = decode(body)
        require(posted['event'] == 'message' and posted['topic'] == oracle['fixture'] and posted['message'] == oracle['value']
                and re.fullmatch(r'[A-Za-z0-9]{1,64}', posted['id']) and type(posted['expires']) is int
                and posted['expires'] >= int(time.time()) + 3600, 'historical notification retention too short')
        oracle.update(messageId=posted['id'], expires=posted['expires'])
        status, body = backend.notification(oracle['fixture'] + '-expiry', oracle['value'], expiry=True)
        require(status == 200, 'expiry notification publish uncertain')
        expiring = decode(body)
        require(expiring['event'] == 'message' and expiring['topic'] == oracle['fixture'] + '-expiry'
                and expiring['message'] == oracle['value'] and re.fullmatch(r'[A-Za-z0-9]{1,64}', expiring['id'])
                and type(expiring['expires']) is int and 0 < expiring['expires'] - time.time() <= 120,
                'explicit short-retention expiry principal required')
        oracle.update(expiryMessageId=expiring['id'], expiryTime=expiring['expires'])
        status, before = backend.notification(oracle['fixture'] + '-expiry', expiry=True)
        require(status == 200 and any(m.get('id') == oracle['expiryMessageId'] for m in map(decode, before.splitlines())),
                'expiry fixture was never observable')
        grace = backend.context.get('expiryGraceSeconds', 90)
        require(type(grace) is int and 1 <= grace <= 120, 'unbounded expiry wait')
        time.sleep(max(0, oracle['expiryTime'] - time.time()) + grace)
    else:
        require(isinstance(source, dict) and set(source) == {'provider', 'fixture', 'value', 'messageId', 'expires', 'expiryMessageId', 'expiryTime'}
                and source['provider'] == 'ntfy' and re.fullmatch(r'events-[a-f0-9]{24}', source['fixture'])
                and re.fullmatch(r'[a-f0-9]{64}', source['value']), 'foreign notification oracle')
        oracle = dict(source)
    require(type(oracle['expires']) is int and type(oracle['expiryTime']) is int
            and oracle['expires'] > time.time() > oracle['expiryTime'], 'original retention window unavailable')
    status, historical = backend.notification(oracle['fixture'])
    require(status == 200, 'authenticated historical query failed')
    matches = [m for m in map(decode, historical.splitlines()) if m.get('id') == oracle['messageId']]
    require(len(matches) == 1 and matches[0].get('message') == oracle['value']
            and matches[0].get('expires') == oracle['expires'], 'historical notification differs')
    status, expired = backend.notification(oracle['fixture'] + '-expiry', expiry=True)
    require(status == 200 and all(m.get('id') != oracle['expiryMessageId'] for m in map(decode, expired.splitlines())),
            'expired notification reappeared')
    require(backend.notification(oracle['fixture'], anonymous=True)[0] in {401, 403}, 'anonymous historical read allowed')
    if phase == 'INSTALL':
        require(backend.notification(oracle['fixture'], 'unauthorized-synthetic', anonymous=True)[0] in {401, 403},
                'anonymous publication allowed; retain uncertain effects')
    return oracle


def journey(target, invocation_id, phase, source, backend):
    require(target in ASSERTIONS and phase in {'INSTALL', 'RESTORE'}, 'unsupported provider journey')
    require((phase == 'INSTALL') == (source is None), 'independent source oracle required')
    if target == 'ntfy':
        return notification_journey(invocation_id, phase, source, backend)
    token = digest(invocation_id.encode())[:24]
    if phase == 'INSTALL':
        oracle = {'provider': target, 'fixture': 'q_' + token, 'value': digest(('synthetic:' + invocation_id).encode())}
    else:
        require(isinstance(source, dict) and set(source) == {'provider', 'fixture', 'value'} and source['provider'] == target,
                'foreign provider source oracle')
        require(re.fullmatch(r'q_[a-f0-9]{24}', source['fixture']) and re.fullmatch(r'[a-f0-9]{64}', source['value']), 'unsafe fixture oracle')
        oracle = dict(source)
    name, value = oracle['fixture'], oracle['value']
    if target in {'postgres', 'mariadb'}:
        if phase == 'INSTALL':
            backend.sql(f"CREATE TABLE {name} (id INTEGER PRIMARY KEY, value VARCHAR(64) NOT NULL);\n"
                        f"BEGIN; INSERT INTO {name} VALUES (1, '{value}'); COMMIT;\n"
                        f"BEGIN; INSERT INTO {name} VALUES (2, 'rolled-back'); ROLLBACK;\n")
        observed = backend.sql(f"SELECT value FROM {name} WHERE id=1; SELECT COUNT(*) FROM {name};\n").stdout.strip().splitlines()
        require(observed == [value, '1'], 'committed/rolled-back historical transaction differs')
        denied = backend.sql('SELECT 1;\n', identifier(backend.context['deniedDatabase']), True)
        require(backend.context['deniedDatabase'] != backend.context['database'], 'denial target equals authorized database')
        expected = r'\b42501\b' if target == 'postgres' else r'ERROR 1044 \(42000\)'
        require(denied.returncode != 0 and re.search(expected, denied.stderr), 'required database authorization denial absent')
        forbidden = backend.sql('CREATE ROLE provider_forbidden_role;\n' if target == 'postgres'
                                else 'CREATE USER provider_forbidden_user IDENTIFIED BY "disabled";\n', allow_failure=True)
        require(forbidden.returncode != 0 and re.search(expected if target == 'postgres' else r'ERROR 1227 \(42000\)',
                                                         forbidden.stderr), 'provider administration privilege leaked')
    elif target == 'valkey':
        key, queue = 'app:' + name, 'app:' + name + ':queue'
        if phase == 'INSTALL':
            require(backend.cache('SET', key, value, 'NX').stdout.strip() == 'OK', 'fixture already exists or write uncertain')
            require(backend.cache('RPUSH', queue, value).stdout.strip() == '1', 'queue fixture not fresh')
            require(backend.cache('LPOP', queue).stdout.strip() == value, 'queue delivery differs')
        require(backend.cache('GET', key).stdout.strip() == value, 'durable cache data differs')
        require(backend.cache('TTL', key).stdout.strip() == '-1', 'durable fixture unexpectedly expires')
        require(backend.cache('LLEN', queue).stdout.strip() == '0', 'consumed queue entry reappeared')
        denied = backend.cache('GET', 'foreign:' + name, allow_failure=True)
        require('NOPERM' in denied.stdout + denied.stderr, 'cross-namespace ACL denial absent')
        forbidden = backend.cache('ACL', 'LIST', allow_failure=True)
        require('NOPERM' in forbidden.stdout + forbidden.stderr, 'cache administration privilege leaked')
    else:
        key = 'acceptance-' + name
        if phase == 'INSTALL':
            require(backend.memcache(f'set {key} 0 0 {len(value)}\r\n{value}\r\nquit\r\n') == 'STORED\n', 'cache write uncertain')
            require(backend.memcache(f'get {key}\r\nquit\r\n') == f'VALUE {key} 0 {len(value)}\n{value}\nEND\n', 'cache read differs')
            backend.restart_memcache()
        require(backend.memcache(f'get {key}\r\nquit\r\n') == 'END\n', 'ephemeral cache survived restart/import')
        require('memcache-data' in backend.process.get('networks', []) and
                all('memcache-data' not in p.get('networks', ['net']) for p in backend.spec['processes']
                    if p['id'] != 'memcached'), 'memcached is not isolated to its owned client network')
    return oracle


def execute(request, target, backend_factory=ProviderBackend):
    require(request.get('schemaVersion') == 1, 'unsupported adapter schema')
    invocation = request['invocation']
    phase = invocation['binding']['phase']
    require(target in ASSERTIONS and phase in {'INSTALL', 'RESTORE'}, 'unsupported provider invocation')
    require(isinstance(invocation['invocationId'], str) and re.fullmatch(r'[A-Za-z0-9_-]{1,128}', invocation['invocationId']), 'invalid invocation identity')
    require(invocation['serviceId'] == target and invocation['surface'] == 'HEADLESS'
            and invocation['variant'] == 'NATIVE', 'foreign adapter invocation')
    expected = ASSERTIONS[target] | (RESTORE_ASSERTIONS if phase == 'RESTORE' else set())
    require(set(invocation['requiredAssertions']) == expected, 'unsupported assertions; do not substitute health checks')
    context = dict(request['context'])
    if target == 'ntfy':
        require(context['origin'] == request['url'], 'notification origin differs from invocation')
    backend = backend_factory(context, invocation)
    backend.observe()
    oracle = journey(target, invocation['invocationId'], phase, request['sourceOracle'], backend)
    backend.observe()  # Verify the target scope still exists after the effects/readback.
    root = Path(request['artifactDirectory'])
    require(root.is_absolute() and root == root.resolve() and stat.S_IMODE(root.stat().st_mode) == 0o700, 'unsafe evidence directory')
    artifact = 'provider-readback.json'
    proof = {'invocationId': invocation['invocationId'], 'provider': target, 'phase': phase,
             'oracle': oracle, 'assertions': sorted(expected), 'bundleSha256': request['context']['bundleSha256']}
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'assertions': {name: True for name in sorted(expected)}, 'artifacts': {artifact: save(root / artifact, proof)}, 'oracle': oracle}


def main(target):
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        result = execute(decode(private(args.request)), target)
        save(Path(args.result), result)
    except Exception:
        raise SystemExit('Provider journey failed or uncertain; retained effects must not be retried') from None

"""Invocation-bound Matrix adapters. All effects are explicit; failure is never retried.

Context: manifest {path,sha256}, stateFile (private synthetic enrolled credential state),
inputsDirectory (prepared inputs), tools {java,chromium,probe,jars:[...]}, each tool
{path,sha256}. Native Podman inspection uses the fixed project runtime namespace.
RESTORE additionally uses independently retained sourceOracle from the shared runner.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import uuid

# Historical standalone V1 and qualified CANONICAL_V2 are distinct immutable stores.
PODMAN = ['/usr/bin/sudo', '-n', '/usr/bin/podman', '--remote=false',
          '--root=/mnt/media/p0-v3/release-runtime/graph', '--runroot=/run/p0-v3-release-runtime/store',
          '--network-config-dir=/mnt/media/p0-v3/release-runtime/network-config']
CANONICAL_PODMAN = ['/usr/bin/sudo', '-n', '/usr/bin/podman', '--remote=false',
          '--module=/mnt/media/p0-v3/runtime-stores/canonical-v2/containers.conf',
          '--root=/mnt/media/p0-v3/runtime-stores/canonical-v2/graph',
          '--runroot=/run/p0-v3-canonical-v2/store',
          '--network-config-dir=/mnt/media/p0-v3/runtime-stores/canonical-v2/networks']
HASH = re.compile(r'[a-f0-9]{64}')
PROBE_SHA256 = 'c8a2b4516242b3d83a750385d539d283dfc7ab499c50111396cd225001578588'
R9_PROBE_SHA256 = '303947dcee22d6f3d0d5c75fa171784948a78e1a9d2bdaf49e6a99fe90383702'
ASSERTIONS = {
    ('element', 'WEB', 'BROWSER'): {'browser-workflow', 'browser-authorization-denial'},
    ('element', 'HEADLESS', 'NATIVE'): {'encrypted-message', 'attachment-readback', 'recovered-device-keys', 'authorization-denial'},
    ('synapse', 'HEADLESS', 'NATIVE'): {'encrypted-room-history', 'media-authorization', 'recovered-device-keys', 'authorization-denial'},
    ('matrix-authentication-service', 'HEADLESS', 'NATIVE'): {'oidc-delegation', 'subject-binding', 'token-denial', 'authorization-denial'},
    ('matrix-authentication-service', 'WEB', 'BROWSER'): {'browser-workflow', 'browser-authorization-denial'},
}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}


def check(value, message='Matrix adapter admission failed'):
    if not value:
        raise ValueError(message)


def private_file(value, limit=4 * 1024 * 1024):
    path = Path(value)
    info = path.lstat()
    check(path.is_absolute() and path.resolve() == path and stat.S_ISREG(info.st_mode)
          and stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.getuid()
          and info.st_nlink == 1 and info.st_size <= limit)
    return path


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def tool(value):
    path = Path(value['path'])
    check(path.is_absolute() and path.resolve() == path and path.is_file()
          and HASH.fullmatch(value['sha256']) and digest(path) == value['sha256'], 'Tool pin mismatch')
    return str(path)


def save(path, value):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'w') as out:
        out.write(json.dumps(value, sort_keys=True)); out.flush(); os.fsync(out.fileno())


def run_json(command):
    result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=True)
    check(len(result.stdout) <= 4 * 1024 * 1024)
    return json.loads(result.stdout)


def inspect(name, process, *, canonical=False):
    data = run_json((CANONICAL_PODMAN if canonical else PODMAN) +
                    ['inspect', 'p0v3-live-' + name + '-' + process])
    check(isinstance(data, list) and len(data) == 1)
    item = data[0]
    check(item['Config']['Labels']['io.p0v3.private-deployment'] == name
          and item['Name'].lstrip('/') == 'p0v3-live-' + name + '-' + process
          and not item['HostConfig'].get('PortBindings'))
    return item


def topology(manifest, generation, source):
    name = manifest['name']
    check(re.fullmatch(r'[a-z][a-z0-9-]{0,39}', name) and name.startswith(generation + '-'))
    daemons = {p['id']: p for p in manifest['processes'] if not p.get('oneShot', False)}
    check({'identity', 'auth', 'element', 'synapse', 'postgres'} <= daemons.keys())
    items = {p: inspect(name, p) for p in daemons}
    network = 'p0v3-live-' + name + '-net'
    networks = run_json(PODMAN + ['network', 'inspect', network])
    check(len(networks) == 1 and networks[0].get('internal') is True)
    for process, item in items.items():
        check(item['State']['Running'] is True and not item['State'].get('Paused', False)
              and set(item['NetworkSettings']['Networks']) == {network})
        check(item['Config'].get('Cmd', []) == daemons[process].get('command', []), 'Runtime command differs from manifest')
    addresses = {host: items[host]['NetworkSettings']['Networks'][network]['IPAddress'] for host in ('identity', 'auth', 'element')}
    check(all(ipaddress.ip_address(ip).is_private for ip in addresses.values()))
    if source is not None:
        check(source['sourceDeployment'] != name and source['sourceDeployment'] != generation)
        check(all(not p.get('oneShot', False) for p in manifest['processes']), 'Restore initializers not retired')
        for item in items.values():
            check('--import-realm' not in item['Config'].get('Cmd', []), 'Realm bootstrap on restore')
            check(not any(v.startswith('KC_BOOTSTRAP_ADMIN_') for v in item['Config'].get('Env', [])), 'Bootstrap credential on restore')
        listed = subprocess.run(PODMAN + ['ps', '--all', '--no-trunc', '--filter',
            'label=io.p0v3.private-deployment=' + name, '--format', '{{.ID}}'],
            capture_output=True, text=True, timeout=30, check=True)
        check(set(listed.stdout.splitlines()) == {item['Id'] for item in items.values()}, 'Unaccounted restore container')
        old_ids = set(source['sourceContainers'].values())
        check(not old_ids.intersection(item['Id'] for item in items.values()))
        for process, expected in source['sourceContainers'].items():
            check(re.fullmatch(r'[a-z][a-z0-9-]{0,39}', process))
            item = inspect(source['sourceDeployment'], process)
            check(item['Id'] == expected and item['State']['Running'] is False
                  and item['State'].get('Pid') == 0 and not item['State'].get('Restarting', False), 'Source is not isolated')
    return items, addresses


def tls_pins(inputs, addresses):
    context = ssl.create_default_context(cafile=str(private_file(inputs / 'trusted-ca.pem')))
    pins = []
    for host, address in addresses.items():
        cert = private_file(inputs / (host + '-web.pem'))
        expected = ssl.PEM_cert_to_DER_cert(cert.read_text())
        with socket.create_connection((address, 8443), timeout=15) as raw:
            with context.wrap_socket(raw, server_hostname=host) as conn:
                check(conn.getpeercert(binary_form=True) == expected, 'TLS certificate identity changed')
        public = subprocess.run(['/usr/bin/openssl', 'x509', '-in', str(cert), '-pubkey', '-noout'], capture_output=True, check=True, timeout=15).stdout
        der = subprocess.run(['/usr/bin/openssl', 'pkey', '-pubin', '-outform', 'DER'], input=public, capture_output=True, check=True, timeout=15).stdout
        pins.append(base64.b64encode(hashlib.sha256(der).digest()).decode())
    return ','.join(pins)


def restore_ledger(inputs, items):
    # The runtime omits an initializer journal for daemon-only recipes. If present it must be
    # the exact empty, container-fingerprint-bound native ledger, not a caller-authored boolean.
    check(not (inputs / 'runtime.jobs.tmp').exists(), 'Uncertain initializer journal')
    path = inputs / 'runtime.jobs'
    if not path.exists():
        check(not path.is_symlink())
        return
    data = private_file(path).read_text()
    ledger = json.loads(data)
    fingerprints = {item['Config']['Labels'].get('io.p0v3.runtime-fingerprint') for item in items.values()}
    check(len(fingerprints) == 1 and ledger.get('fingerprint') in fingerprints)
    check(set(ledger) == {'fingerprint', 'checksum'})
    unsigned = json.dumps({'fingerprint': ledger['fingerprint']}, separators=(',', ':'))
    expected = {'fingerprint': ledger['fingerprint'], 'checksum': hashlib.sha256(unsigned.encode()).hexdigest()}
    check(data == json.dumps(expected, separators=(',', ':')), 'Initializer journal was replayed or changed')


def mas_subjects(deployment, subjects):
    check(set(subjects) == {'owner', 'reader'})
    canonical = deployment.endswith(('-canonical-release-v2', '-v2'))
    statement = ('SELECT u.username,l.subject,l.upstream_oauth_provider_id::text,u.user_id::text,u.can_request_admin '
                 'FROM users u JOIN upstream_oauth_links l ON l.user_id=u.user_id ORDER BY u.username')
    result = subprocess.run((CANONICAL_PODMAN if canonical else PODMAN) +
                            ['exec', '--user', '999', 'p0v3-live-' + deployment + '-postgres',
                            'psql', '-X', '-U', 'postgres', '-d', 'mas', '-At', '-F', '\t', '-c', statement],
                            capture_output=True, text=True, timeout=30, check=True)
    rows = result.stdout.strip().splitlines()
    check(len(rows) == 2, 'Unexpected MAS identity set')
    def ulid(value):
        check(re.fullmatch(r'[0-7][0-9A-HJKMNP-TV-Z]{25}', value))
        number = 0
        for char in value: number = number * 32 + '0123456789ABCDEFGHJKMNPQRSTVWXYZ'.index(char)
        return str(uuid.UUID(int=number))
    seen = set()
    for row in rows:
        who, subject, provider, mas_id, admin = row.split('\t')
        check(who in subjects and who not in seen)
        seen.add(who)
        check(subject == subjects[who]['upstreamSubject'] and mas_id == ulid(subjects[who]['masSubject'])
              and provider == ulid('01HFVBY12TMNTYTBV8W921M5FA') and admin == 'f', 'MAS subject binding mismatch')
    return True


def selected_r9(manifest, generation, context, phase):
    """Match the controller-pinned r9 source binding, not an alias for historical V2."""
    graph = context['selectedR9Graph']
    binding = manifest['fragmentBinding']
    resources = binding['resources']
    check(set(graph) == {'indexSha256', 'manifestSha256'} and
          all(HASH.fullmatch(graph[key]) for key in graph) and
          manifest['name'] == generation + '-v2' and manifest['store'] == 'CANONICAL_V2' and
          binding['recipe'] == 'canonical-shared-core-v3' and binding['phase'] == phase and
          resources['fragments/v3/canonical/r9/index.yaml'] == graph['indexSha256'] and
          resources['fragments/v3/canonical/r9/manifest.yaml'] == graph['manifestSha256'] and
          {'fragments/v3/matrix-authentication-service/r3/fragment.yaml',
           'fragments/v3/livekit/r1/fragment.yaml'} <= set(resources),
          'Selected r9 Matrix recipe/index/phase authority missing')
    return manifest['name']


def canonical_topology(manifest, generation, source, client_id, context, phase):
    name = selected_r9(manifest, generation, context, phase)
    daemons = {p['id']: p for p in manifest['processes'] if not p.get('oneShot', False)}
    needed = {'postgres', 'keycloak', 'mas', 'element-web', 'synapse', 'livekit',
              'rtc-authorizer', 'rtc-web', 'caddy'}
    check(needed <= daemons.keys())
    # The complete r9 contains unrelated on-demand members; do not demand those
    # daemons are running merely to prove this original Matrix feature.
    items = {p: inspect(name, p, canonical=True) for p in sorted(needed)}
    for process, item in items.items():
        expected = {'p0v3-live-' + name + '-' + network for network in daemons[process]['networks']}
        check(item['State']['Running'] is True and item['State']['Pid'] > 1 and
              set(item['NetworkSettings']['Networks']) == expected and
              item['Config'].get('Cmd', []) == daemons[process].get('command', []) and
              item['Image'].removeprefix('sha256:') == daemons[process]['imageId'],
              'Native Matrix process differs from single shared release recipe')
        check(all(re.fullmatch(r'p0v3-live-[a-z0-9-]{1,70}', net) for net in expected))
        for net in expected:
            networks = run_json(CANONICAL_PODMAN + ['network', 'inspect', net])
            check(len(networks) == 1 and networks[0]['internal'] == (net != 'p0v3-live-' + name + '-ingress-egress'),
                  'A feature joined an external provider network')
    if client_id is None:
        # HOST_NATIVE has no QClient CID: inspect the original selected Caddy CID
        # under the owner-held native scope, then enter ONLY its private netns.
        check(context['executionMode'] == 'HOST_NATIVE')
        client = [items['caddy']]
        network = 'p0v3-live-' + name + '-ingress-control'
        check(network in client[0]['NetworkSettings']['Networks'] and
              client[0]['Config']['Labels']['io.p0v3.private-deployment'] == name and
              client[0]['State']['Running'] is True and client[0]['State']['Pid'] > 1)
    else:
        check(context['executionMode'] == 'QCLIENT_RUNNER' and
              re.fullmatch(r'[a-f0-9]{64}', client_id), 'Missing fixed native restricted client')
        client = run_json(CANONICAL_PODMAN + ['inspect', client_id])
        check(len(client) == 1 and client[0]['Id'] == client_id and
              client[0]['Config']['Labels']['io.p0v3.private-deployment'] == name and
              client[0]['State']['Running'] is True and client[0]['State']['Pid'] > 1 and
              not client[0]['HostConfig'].get('PortBindings'))
        client_nets = set(client[0]['NetworkSettings']['Networks'])
        allowed = client_nets & set(items['caddy']['NetworkSettings']['Networks'])
        check(len(client_nets) == 1 and len(allowed) == 1 and
              next(iter(client_nets)) != 'p0v3-live-' + name + '-ingress-egress',
              'Client must use a single target-only network with Caddy')
        network = next(iter(allowed))
    network_inspection = run_json(CANONICAL_PODMAN + ['network', 'inspect', network])
    check(len(network_inspection) == 1 and network_inspection[0]['internal'] is True)
    address = items['caddy']['NetworkSettings']['Networks'][network]['IPAddress']
    check(ipaddress.ip_address(address).version == 4 and ipaddress.ip_address(address).is_private)
    if source is not None:
        check(source['sourceDeployment'] != name and source['sourceDeployment'] != generation and
              HASH.fullmatch(source['sourceRecipeSha256']) and
              all(not p.get('oneShot', False) for p in manifest['processes']),
              'Recovered Matrix graph retained initializer or overwrote source')
        check(not any(p.startswith('KC_BOOTSTRAP_ADMIN_') for item in items.values()
                      for p in item['Config'].get('Env', [])))
        check(set(source['sourceContainers']) == set(items) and
              source['sourceDeployment'] == source['sourceGenerationId'] + '-v2')
        for process, old_id in source['sourceContainers'].items():
            old = inspect(source['sourceDeployment'], process, canonical=True)
            check(old['Id'] == old_id and old_id != items[process]['Id'] and
                  old['State']['Running'] is False and old['State']['Pid'] == 0 and
                  not old['State'].get('Restarting', False), 'Original Matrix source resumed')
    return items, client[0], address


def qclient_topology(manifest, generation, source, context, phase, directory, invocation):
    """Use owner-held post-start native observation inside QClient, never host Podman/sudo."""
    name = selected_r9(manifest, generation, context, phase)
    raw = private_file(context['selectedNativeObservationFile'], 262144).read_bytes()
    gate = json.loads(private_file(directory / 'qualification-client-gate.json', 65536).read_text())
    intent = json.loads(private_file(context['qualificationClientIntentFile'], 65536).read_text())
    native = json.loads(private_file(context['qualificationClientNativeFile'], 65536).read_text())
    policy_bytes = private_file(context['qualificationClientPolicyFile'], 65536).read_bytes()
    policy = json.loads(policy_bytes)
    observed = json.loads(raw)
    check(gate['requestSha256'] == intent['requestSha256'] and
          gate['policySha256'] == hashlib.sha256(policy_bytes).hexdigest() and
          policy['generationId'] == generation and policy['invocationId'] == invocation and
          policy['clientNetwork'] == 'qualification-web' and
          policy['containerId'] == native['containerId'] == gate['nativeContainerId'] and
          policy['containerPid'] == native['pid'] and
          policy['containerNetnsInode'] == native['netnsInode'] == os.stat('/proc/self/ns/net').st_ino and
          policy['caddyClientIp'] == observed['caddyClientIp'],
          'Matrix selected QClient native policy/actor/netns gate missing')
    needed = {'postgres', 'keycloak', 'mas', 'element-web', 'synapse', 'livekit',
              'rtc-authorizer', 'rtc-web', 'caddy'}
    check(gate['selectedNativeObservationSha256'] == hashlib.sha256(raw).hexdigest() and
          gate['invocationId'] == invocation and gate['nativeContainerId'] == observed['client']['Id'] and
          observed['generationId'] == generation and observed['bundleSha256'] == context['bundleSha256'] and
          observed['manifestSha256'] == context['manifest']['sha256'] and
          set(observed['processes']) == needed and
          observed['client']['netnsInode'] == os.stat('/proc/self/ns/net').st_ino and
          observed['client']['Config']['Labels']['io.p0v3.private-deployment'] == name and
          observed['client']['State']['Running'] is True and
          observed['client']['State']['Pid'] > 1,
          'Matrix QClient missing current original native actor/netns observation')
    listed = {p['id']: p for p in manifest['processes'] if p['id'] in needed}
    check(set(listed) == needed)
    for process, item in observed['processes'].items():
        expected = listed[process]
        check(item['Config']['Labels']['io.p0v3.private-deployment'] == name and
              item['Name'].lstrip('/') == 'p0v3-live-' + name + '-' + process and
              item['Image'].removeprefix('sha256:') == expected['imageId'] and
              item['State']['Running'] is True and item['State']['Pid'] > 1 and
              set(item['NetworkSettings']['Networks']) ==
                {'p0v3-live-' + name + '-' + net for net in expected['networks']},
              'Matrix native actor changed after owner post-start observation')
    client = observed['client']; caddy = observed['processes']['caddy']
    networks = set(client['NetworkSettings']['Networks']) & set(caddy['NetworkSettings']['Networks'])
    check(len(client['NetworkSettings']['Networks']) == len(networks) == 1 and
          next(iter(networks)) != 'p0v3-live-' + name + '-ingress-egress')
    address = caddy['NetworkSettings']['Networks'][next(iter(networks))]['IPAddress']
    check(address == observed['caddyClientIp'] and
          ipaddress.ip_address(address).is_private and not ipaddress.ip_address(address).is_loopback)
    if source is not None:
        check(source['sourceGenerationId'] != generation and
              source['sourceDeployment'] == source['sourceGenerationId'] + '-v2' and
              set(source['sourceContainers']) == needed and
              context['sourceStoppedProofSha256'] == observed['sourceStoppedProofSha256'],
              'Matrix restored target lacks held stopped source')
    return observed['processes'], client, address


def canonical_pins(context, namespace_pid, address):
    hosts = ('auth.datamancy.net', 'chat.datamancy.net', 'matrix-auth.datamancy.net',
             'matrix.datamancy.net', 'matrix-rtc.datamancy.net')
    check(set(context['hostTls']) == set(hosts))
    pins = []
    for host in hosts:
        config = context['hostTls'][host]
        cert = private_file(config['leafFile'])
        ca = private_file(config['caFile'])
        expected = ssl.PEM_cert_to_DER_cert(cert.read_text())
        check(HASH.fullmatch(config['leafSha256']) and
              hashlib.sha256(expected).hexdigest() == config['leafSha256'] and
              b'BEGIN CERTIFICATE' in ca.read_bytes())
        if context['executionMode'] == 'QCLIENT_RUNNER':
            trust = ssl.create_default_context(cadata=ca.read_text())
            trust.minimum_version = ssl.TLSVersion.TLSv1_2
            with socket.create_connection((address, 443), timeout=15) as raw:
                with trust.wrap_socket(raw, server_hostname=host) as secured:
                    check(secured.getpeercert(binary_form=True) == expected,
                          'QClient original-host SNI/PKIX leaf changed')
            pin = config['spkiSha256Base64']
            check(re.fullmatch(r'[A-Za-z0-9+/]{43}=', pin) and
                  config['caSha256'] == hashlib.sha256(ca.read_bytes()).hexdigest(),
                  'Matrix QClient original graph issuer/SPKI changed')
            pins.append(pin)
        else:
            command = ['/usr/bin/sudo', '-n', '/usr/bin/nsenter', '--target=' + str(namespace_pid),
                       '--net', '--setuid=' + str(os.getuid()), '--setgid=' + str(os.getgid()),
                       '/usr/bin/openssl', 's_client', '-connect', address + ':443', '-servername', host,
                       '-verify_hostname', host, '-verify_return_error', '-CAfile', str(ca), '-showcerts']
            result = subprocess.run(command, input=b'', capture_output=True, timeout=25)
            check(result.returncode == 0 and len(result.stdout) < 131072, 'Restricted hostname TLS failed')
            match = re.search(rb'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+?-----END CERTIFICATE-----', result.stdout)
            check(match and ssl.PEM_cert_to_DER_cert(match.group().decode()) == expected,
                  'Original-hostname leaf changed')
            public = subprocess.run(['/usr/bin/openssl', 'x509', '-in', str(cert), '-pubkey', '-noout'],
                                    capture_output=True, check=True, timeout=15).stdout
            der = subprocess.run(['/usr/bin/openssl', 'pkey', '-pubin', '-outform', 'DER'],
                                 input=public, capture_output=True, check=True, timeout=15).stdout
            pins.append(base64.b64encode(hashlib.sha256(der).digest()).decode())
    return ','.join(pins), hosts


def original_mas_subject(deployment, state):
    """Read ORIGINAL MAS native linked users after browser source login, no realm rewrite."""
    statement = ('SELECT u.username,l.subject,u.user_id::text FROM users u '
                 'JOIN upstream_oauth_links l ON l.user_id=u.user_id ORDER BY u.username')
    result = subprocess.run(CANONICAL_PODMAN + ['exec', '--user', '999', 'p0v3-live-' + deployment + '-postgres',
                            'psql', '-X', '-U', 'postgres', '-d', 'mas', '-At', '-F', '\t', '-c', statement],
                            capture_output=True, text=True, timeout=30)
    check(result.returncode == 0 and len(result.stdout) < 32768)
    rows = [row.split('\t') for row in result.stdout.strip().splitlines()]
    check(len(rows) == 2 and all(len(row) == 3 for row in rows))
    subjects = {name: (subject, native) for name, subject, native in rows}
    check(set(subjects) == {'owner', 'reader'} and
          all(subjects[name][0] == state['users'][name]['subject'] and
              str(uuid.UUID(subjects[name][1])) == subjects[name][1] for name in subjects))
    return {who: subjects[who][1] for who in ('owner', 'reader')}


def original_owner_session(custody, invocation, observed, state):
    """Verify original MAS-PKCE owner bearer sealed OUTSIDE oracle/stdout artifacts.

    The runner never generates a credential: Java issued it from the registered
    Element client after the real original browser workflow and tested whoami.
    C1 must independently bind these private INSTALL bytes and their durable
    owner-held refresh lineage to the imported RESTORE target, the completed
    same-phase readback and the original subject before Android projection.
    RESTORE does not issue a second standalone owner PKCE session.
    """
    token_path = custody / (invocation['invocationId'] + '-original-owner-session.token')
    attempted = token_path.with_name(token_path.name + '.intent.json')
    check(private_file(attempted, 8192).is_file())
    intent = json.loads(attempted.read_text())
    check(intent == {'invocationId': invocation['invocationId'],
                     'clientId': '01J00000000000000000000001',
                     'issuer': 'https://matrix-auth.datamancy.net/',
                     'ownerUserId': '@owner:matrix.datamancy.net'},
          'Original Matrix session attempt changed after selected owner PKCE')
    token = private_file(token_path, 8192).read_bytes()
    refresh = private_file(token_path.with_name(token_path.name + '.refresh'), 8192).read_bytes()
    check(re.fullmatch(rb'[A-Za-z0-9._~+/=-]{40,8192}', token) and
          re.fullmatch(rb'[A-Za-z0-9._~+/=-]{40,8192}', refresh) and token != refresh and
          hashlib.sha256(refresh).hexdigest() == observed['ownerSessionRefreshSha256'] and
          hashlib.sha256(token).hexdigest() == observed['ownerSessionSha256'] and
          observed['ownerSessionUserId'] == '@owner:matrix.datamancy.net' and
          observed['ownerSessionUpstreamSubject'] == state['users']['owner']['subject'] and
          re.fullmatch(r'[a-f0-9-]{36}', observed['ownerSessionMasSubject']) and
          observed['ownerSessionClientId'] == '01J00000000000000000000001' and
          type(observed['ownerSessionDeviceCount']) is int and observed['ownerSessionDeviceCount'] >= 1,
          'Original owner MAS-PKCE bearer is absent, altered or not source-bound')
    return token_path


def original_reader_session(custody, invocation, observed, state):
    """Bind independently issued reader PKCE bytes to the ORIGINAL encrypted room.

    No bearer or refresh bytes enter the result/oracle. A partial reader attempt is
    retained and cannot become a completed Element case or be silently retried.
    """
    invocation_id = invocation['invocationId']
    token_path = custody / (invocation_id + '-original-reader-session.token')
    attempted = token_path.with_name(token_path.name + '.intent.json')
    intent = json.loads(private_file(attempted, 8192).read_text())
    room = observed['oracle']['room']
    check(intent == {'invocationId': invocation_id,
                     'clientId': '01J00000000000000000000001',
                     'issuer': 'https://matrix-auth.datamancy.net/',
                     'readerUserId': '@reader:matrix.datamancy.net',
                     'roomId': room} and
          re.fullmatch(r'![A-Za-z0-9_-]{8,80}:matrix\.datamancy\.net', room),
          'Original reader PKCE intent differs from original room')
    token = private_file(token_path, 8192).read_bytes()
    refresh_path = token_path.with_name(token_path.name + '.refresh')
    refresh = private_file(refresh_path, 8192).read_bytes()
    check(re.fullmatch(rb'[A-Za-z0-9._~+/=-]{40,8192}', token) and
          re.fullmatch(rb'[A-Za-z0-9._~+/=-]{40,8192}', refresh) and
          token != refresh and
          digest(token_path) == observed['readerSessionSha256'] and
          digest(refresh_path) == observed['readerSessionRefreshSha256'] and
          observed['readerSessionSha256'] != observed['ownerSessionSha256'] and
          observed['readerSessionRefreshSha256'] != observed['ownerSessionRefreshSha256'] and
          observed['readerSessionUserId'] == '@reader:matrix.datamancy.net' and
          observed['readerSessionRoomId'] == room and
          observed['readerSessionUpstreamSubject'] == state['users']['reader']['subject'] and
          observed['readerSessionUpstreamSubject'] != observed['ownerSessionUpstreamSubject'] and
          re.fullmatch(r'[a-f0-9-]{36}', observed['readerSessionMasSubject']) and
          observed['readerSessionMasSubject'] != observed['ownerSessionMasSubject'] and
          observed['readerSessionClientId'] == '01J00000000000000000000001' and
          re.fullmatch(r'[A-Za-z0-9_-]{8,80}', observed['readerSessionDeviceId']) and
          observed['readerSessionDeviceId'] != observed['ownerSessionDeviceId'] and
          type(observed['readerSessionDeviceCount']) is int and
          observed['readerSessionDeviceCount'] >= 1,
          'Reader MAS-PKCE session not issuer-acknowledged, independent or original-room-bound')
    return {'readerUserId': observed['readerSessionUserId'],
            'readerMasSubject': observed['readerSessionMasSubject'],
            'readerUpstreamSubject': observed['readerSessionUpstreamSubject'],
            'readerDeviceId': observed['readerSessionDeviceId'],
            'roomId': room, 'registeredClientId': observed['readerSessionClientId'],
            'privateTokenPath': str(token_path), 'privateTokenSha256': digest(token_path),
            'privateRefreshPath': str(refresh_path), 'privateRefreshSha256': digest(refresh_path)}


def canonical_execute(request, result_path):
    check(request['schemaVersion'] == 1)
    invocation, context = request['invocation'], request['context']
    binding = invocation['binding']
    key = (invocation['serviceId'], invocation['surface'], invocation['variant'])
    check(key in ASSERTIONS and invocation['journey'] == 'workflow' and
          binding['phase'] in ('INSTALL', 'RESTORE') and
          re.fullmatch(r'q-[a-f0-9]{12}', binding['generationId']) and
          re.fullmatch(r'case-[a-f0-9-]{36}', invocation['invocationId']))
    expected = ASSERTIONS[key] | (RESTORE if binding['phase'] == 'RESTORE' else set())
    check(set(invocation['requiredAssertions']) == expected and
          request['url'] == {'element': 'https://chat.datamancy.net/',
                             'synapse': 'https://matrix.datamancy.net/',
                             'matrix-authentication-service': 'https://matrix-auth.datamancy.net/'}[key[0]])
    source = request['sourceOracle']
    restoring = binding['phase'] == 'RESTORE'
    check((source is not None) == restoring)
    directory = Path(request['artifactDirectory'])
    check(directory.is_absolute() and directory.resolve() == directory and directory.is_dir() and
          stat.S_IMODE(directory.stat().st_mode) == 0o700 and directory.stat().st_uid == os.getuid())
    manifest_path = private_file(context['manifest']['path'])
    check(HASH.fullmatch(context['manifest']['sha256']) and digest(manifest_path) == context['manifest']['sha256'])
    manifest = json.loads(manifest_path.read_text())
    if restoring:
        original_manifest_file = private_file(context['originalSourceManifestFile'])
        check(digest(original_manifest_file) == source['sourceRecipeSha256'],
              'Original signed release recipe changed')
        original_manifest = json.loads(original_manifest_file.read_text())
        check(selected_r9(original_manifest, source['sourceGenerationId'], context, 'INSTALL') ==
              source['sourceDeployment'] and
              original_manifest['store'] == source['sourceStore'] == 'CANONICAL_V2' and
              original_manifest['volumes'] == manifest['volumes'] and
              {'synapse', 'postgres', 'caddy-data', 'caddy-config'} <=
              {v['id'] for v in original_manifest['volumes']},
              'Original Synapse/identity volume mapping changed')
    client_id = context.get('restrictedClientContainerId') if invocation['surface'] == 'WEB' else None
    if invocation['surface'] == 'WEB':
        items, client, caddy_address = qclient_topology(manifest, binding['generationId'], source,
            context, binding['phase'], directory, invocation['invocationId'])
    else:
        items, client, caddy_address = canonical_topology(manifest, binding['generationId'], source,
            client_id, context, binding['phase'])
    inputs = Path(context['inputsDirectory'])
    check(inputs.is_absolute() and inputs.resolve() == inputs)
    if restoring:
        source_inputs = Path(context['originalSourceInputsDirectory'])
        check(source_inputs.is_absolute() and source_inputs.resolve() == source_inputs and
              source_inputs != inputs and source_inputs.is_dir())
        for original_file in ('synapse-homeserver.yaml', 'mas.yaml', 'element.json',
                              'livekit.yaml', 'rtc-registration.yaml', 'mas-signing.pem'):
            check(private_file(source_inputs / original_file).read_bytes() ==
                  private_file(inputs / original_file).read_bytes(),
                  'Original signing/encryption configuration was replaced')
        restore_ledger(inputs, items)
    pins, hosts = canonical_pins(context, client['State']['Pid'], caddy_address)
    state = json.loads(private_file(context['originalIdentityStateFile']).read_text())
    check(set(state['users']) >= {'owner', 'reader'} and
          all(state['users'][who]['enrolled'] for who in ('owner', 'reader')),
          'Original registered owner/reader MFA is unavailable')
    if restoring:
        if key[0] != 'matrix-authentication-service':
            check(all(state['users'][who].get('recoveryKey') for who in ('owner', 'reader')),
                  'Original encrypted recovery custody missing')
        check(digest(private_file(context['originalIdentityStateFile'])) == source['credentialCustodySha256'],
              'Original protected Matrix recovery custody changed')
    custody = Path(context['credentialCustodyDirectory'])
    check(custody.is_absolute() and custody.resolve() == custody and custody.is_dir() and
          custody != directory and stat.S_IMODE(custody.stat().st_mode) == 0o700 and
          custody.stat().st_uid == os.getuid())
    state_copy = custody / (invocation['invocationId'] + '-state.json')
    save(state_copy, state)
    tools = context['tools']
    java, chromium, probe = (tool(tools[k]) for k in ('java', 'chromium', 'probe'))
    check(tools['probe']['sha256'] == context['selectedR9MatrixProbeSha256'] == R9_PROBE_SHA256 and
          tools['probe']['sha256'] != PROBE_SHA256,
          'Matrix r9 probe must implement selected external SNI/PKIX origins, not old internal topology')
    jars = [tool(jar) for jar in tools['jars']]
    check(len(jars) == 4 and len(set(jars)) == 4)
    values = {'qualified': True, 'canonical': True, 'directory': str(directory),
              'custodyStatePath': str(state_copy),
              'invocationId': invocation['invocationId'], 'serviceId': key[0],
              'issueOwnerSession': key == ('element', 'HEADLESS', 'NATIVE') and not restoring,
              'ownerSessionFile': str(custody / (invocation['invocationId'] + '-original-owner-session.token')),
              'sourceOracle': source['feature'] if source else None, 'chromium': chromium,
              'hosts': ', '.join('MAP ' + host + ' ' + caddy_address for host in hosts) + ', MAP * ~NOTFOUND',
              'caddyAddress': caddy_address, 'hostTls': context['hostTls'], 'pins': pins}
    # Execute ONLY in the independently inspected target-only client namespace; no public
    # or source bridge is available and the browser itself enforces exact host allowlisting.
    command = ([java] if invocation['surface'] == 'WEB' else
        ['/usr/bin/sudo', '-n', '/usr/bin/nsenter', '--target=' + str(client['State']['Pid']),
         '--net', '--setuid=' + str(os.getuid()), '--setgid=' + str(os.getgid()), java]) + [
        '-Djava.io.tmpdir=' + str(directory), '--class-path', ':'.join(jars), probe]
    result = subprocess.run(command, input=json.dumps(values), capture_output=True, text=True, timeout=900,
                            env={'PATH': '/usr/bin:/bin', 'HOME': str(directory), 'TMPDIR': str(directory),
                                 'PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD': '1'})
    check(result.returncode == 0 and len(result.stdout) < 1048576,
          'Original Matrix browser operation uncertain; no replay')
    observed = json.loads(result.stdout)
    check(observed['invocationId'] == invocation['invocationId'])
    if key == ('element', 'HEADLESS', 'NATIVE') and not restoring:
        original_owner_session(custody, invocation, observed, state)
        reader_session = original_reader_session(custody, invocation, observed, state)
    else:
        check(not any(field.startswith(('ownerSession', 'readerSession')) for field in observed),
              'RESTORE must not mint another original owner or reader PKCE session')
    if key[0] == 'matrix-authentication-service' and invocation['surface'] == 'HEADLESS':
        observed['subject-binding'] = mas_subjects(manifest['name'], observed['oracle']['subjects'])
    if key == ('element', 'HEADLESS', 'NATIVE'):
        observed['encrypted-message'] = observed.get('encrypted-room-history') is True
        observed['attachment-readback'] = observed.get('media-authorization') is True
    check(all(observed.get(name) is True for name in ASSERTIONS[key]), 'Missing original Matrix evidence')
    if invocation['surface'] == 'WEB':
        current, current_client, current_address = qclient_topology(manifest, binding['generationId'], source,
            context, binding['phase'], directory, invocation['invocationId'])
    else:
        current, current_client, current_address = canonical_topology(manifest, binding['generationId'], source,
            client_id, context, binding['phase'])
    check(current_client['Id'] == client['Id'] and current_address == caddy_address and
          {p: item['Id'] for p, item in current.items()} == {p: item['Id'] for p, item in items.items()} and
          digest(manifest_path) == context['manifest']['sha256'], 'Original source or target changed')
    if restoring:
        restore_ledger(inputs, current)
        check(observed['oracle'] == source['feature'], 'Original encrypted Matrix source changed')
        if key == ('element', 'HEADLESS', 'NATIVE'):
            native_subjects = original_mas_subject(manifest['name'], state)
            original_matrix = json.loads(private_file(context['originalMatrixOracleFile']).read_text())
            check(native_subjects['owner'] == original_matrix['masSubject'] and
                  native_subjects['reader'] == original_matrix['masReaderSubject'] and
                  original_matrix['sourceGenerationId'] == source['sourceGenerationId'] and
                  original_matrix['sourceRecipeSha256'] == source['sourceRecipeSha256'] and
                  original_matrix['matrixUserId'] == source['feature']['sender'] == '@owner:matrix.datamancy.net' and
                  state['users']['owner']['subject'] != state['users']['reader']['subject'],
                  'Restored MAS owner differs from captured original browser/native identity')
        oracle = source
    else:
        persisted = json.loads(private_file(state_copy).read_text())
        check(all(persisted['users'][who]['subject'] == state['users'][who]['subject']
                  for who in ('owner', 'reader')))
        oracle = {'feature': observed['oracle'], 'sourceGenerationId': binding['generationId'],
                  'sourceDeployment': manifest['name'], 'sourceStore': 'CANONICAL_V2',
                  'sourceRecipeSha256': context['manifest']['sha256'],
                  'credentialCustodySha256': digest(state_copy),
                  'sourceContainers': {p: item['Id'] for p, item in items.items()}}
        if key[0] != 'matrix-authentication-service':
            check(all(persisted['users'][who].get('recoveryKey') for who in ('owner', 'reader')))
            oracle['ownerRecoveryKeySha256'] = hashlib.sha256(
                persisted['users']['owner']['recoveryKey'].replace(' ', '').encode()).hexdigest()
            oracle['readerRecoveryKeySha256'] = hashlib.sha256(
                persisted['users']['reader']['recoveryKey'].replace(' ', '').encode()).hexdigest()
        if key == ('element', 'HEADLESS', 'NATIVE'):
            feature = observed['oracle']
            check(feature['sender'] == '@owner:matrix.datamancy.net' and
                  feature['algorithm'] == 'm.megolm.v1.aes-sha2' and
                  feature['forbiddenRoomId'] != feature['room'] and
                  feature['forbiddenRoomName'].startswith('DeniedMatrix') and
                  feature['forbiddenEventId'] != feature['event'])
            client_key = private_file(context['originalClientMediaKeyFile']).read_text().strip()
            check(re.fullmatch(r'[a-f0-9]{64}', client_key))
            check(invocation['surface'] == 'HEADLESS',
                  'Native MAS source-ID readback must run under owner-held HOST_NATIVE scope')
            native_subjects = original_mas_subject(manifest['name'], persisted)
            check(observed['ownerSessionMasSubject'] == native_subjects['owner'] and
                  observed['readerSessionMasSubject'] == native_subjects['reader'] and
                  reader_session['readerMasSubject'] == native_subjects['reader'],
                  'PKCE owner/reader differ from original MAS native linked accounts')
            original_matrix = {'sourceGenerationId': binding['generationId'],
                'sourceStore': 'CANONICAL_V2',
                'sourceDeployment': manifest['name'], 'sourceContainers': oracle['sourceContainers'],
                'sourceRecipeSha256': oracle['sourceRecipeSha256'],
                'matrixUserId': feature['sender'], 'matrixOwnerId': feature['sender'],
                'matrixReaderId': '@reader:matrix.datamancy.net',
                'masSubject': native_subjects['owner'], 'masReaderSubject': native_subjects['reader'],
                'roomId': feature['room'], 'roomName': 'Qualified encrypted fixture',
                'eventId': feature['event'], 'cipherSha256': feature['ciphertextSha256'],
                'messageText': feature['message'], 'algorithm': feature['algorithm'],
                'sessionId': feature['session'],
                'forbiddenRoomId': feature['forbiddenRoomId'],
                'forbiddenRoomName': feature['forbiddenRoomName'],
                'forbiddenEventId': feature['forbiddenEventId'],
                'forbiddenCipherSha256': feature['forbiddenCipherSha256'],
                'mediaUri': feature['media'], 'mediaSha256': feature['mediaSha256'],
                'recoveryKeySha256': oracle['ownerRecoveryKeySha256'],
                'readerRecoveryKeySha256': oracle['readerRecoveryKeySha256'],
                'mediaKeySha256': hashlib.sha256(client_key.encode()).hexdigest(),
                'readerSessionAccessSha256': reader_session['privateTokenSha256'],
                'readerSessionRefreshSha256': reader_session['privateRefreshSha256'],
                'readerSessionDeviceId': reader_session['readerDeviceId']}
            # No controller-authored synthetic oracle; this immutable protected source is
            # created only after browser E2EE + MAS native readback and before source capture.
            original_path = Path(context['originalMatrixOracleFile'])
            check(original_path.is_absolute() and original_path.resolve() == original_path and
                  original_path.parent != directory and
                  stat.S_IMODE(original_path.parent.stat().st_mode) == 0o700)
            save(original_path, original_matrix)
    artifact = directory / 'matrix-original-observation.json'
    save(artifact, observed)
    artifacts = {artifact.name: digest(artifact)}
    if key == ('element', 'HEADLESS', 'NATIVE') and not restoring:
        token_path = original_owner_session(custody, invocation, observed, state)
        receipt = directory / 'matrix-original-owner-session.json'
        save(receipt, {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'phase': 'INSTALL', 'sourceGenerationId': binding['generationId'],
            'targetGenerationId': binding['generationId'], 'targetManifestSha256': context['manifest']['sha256'],
            'ownerUserId': observed['ownerSessionUserId'], 'ownerMasSubject': observed['ownerSessionMasSubject'],
            'ownerUpstreamSubject': observed['ownerSessionUpstreamSubject'],
            'registeredClientId': observed['ownerSessionClientId'],
            'privateTokenPath': str(token_path), 'privateTokenSha256': observed['ownerSessionSha256'],
            'privateRefreshPath': str(token_path.with_name(token_path.name + '.refresh')),
            'privateRefreshSha256': observed['ownerSessionRefreshSha256']})
        artifacts[receipt.name] = digest(receipt)
        reader_receipt = directory / 'matrix-original-reader-session.json'
        save(reader_receipt, {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'phase': 'INSTALL', 'sourceGenerationId': binding['generationId'],
            'targetGenerationId': binding['generationId'],
            'targetManifestSha256': context['manifest']['sha256'],
            **reader_session})
        artifacts[reader_receipt.name] = digest(reader_receipt)
    if key[0] != 'matrix-authentication-service':
        screenshot = directory / 'qualified-recovered.png'
        check(screenshot.is_file() and not screenshot.is_symlink())
        screenshot.chmod(0o600)
        private_file(screenshot, 16 * 1024 * 1024)
        artifacts[screenshot.name] = digest(screenshot)
    save(result_path, {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
                       'assertions': {name: True for name in sorted(expected)},
                       'artifacts': artifacts, 'oracle': oracle})


def execute(request, result_path):
    if request.get('context', {}).get('canonicalRecipe') == 'canonical-shared-core-v3':
        return canonical_execute(request, result_path)
    check(request.get('context', {}).get('canonicalRecipe') != 'canonical-release-v2' or
          request['invocation']['binding']['generationId'] + '-canonical-release-v2' ==
          json.loads(private_file(request['context']['manifest']['path']).read_text())['name'])
    check(request['schemaVersion'] == 1)
    invocation = request['invocation']; binding = invocation['binding']
    key = (invocation['serviceId'], invocation['surface'], invocation['variant'])
    check(key in ASSERTIONS and invocation['journey'] == 'workflow')
    check(binding['phase'] in ('INSTALL', 'RESTORE'))
    check(re.fullmatch(r'[a-z][a-z0-9-]{0,95}', binding['generationId']))
    check(re.fullmatch(r'case-[a-f0-9-]{36}', invocation['invocationId']))
    restoring = binding['phase'] == 'RESTORE'
    expected_assertions = ASSERTIONS[key] | (RESTORE if restoring else set())
    check(set(invocation['requiredAssertions']) == expected_assertions)
    check(request['url'] == 'https://element:8443')
    source = request['sourceOracle']
    check((source is not None) == restoring)
    directory = Path(request['artifactDirectory'])
    info = directory.lstat()
    check(directory.is_absolute() and directory.resolve() == directory and stat.S_ISDIR(info.st_mode)
          and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid())
    context = request['context']
    manifest_path = private_file(context['manifest']['path'])
    check(digest(manifest_path) == context['manifest']['sha256'])
    manifest = json.loads(manifest_path.read_text())
    items, addresses = topology(manifest, binding['generationId'], source)
    inputs = Path(context['inputsDirectory'])
    check(inputs.is_absolute() and inputs.resolve() == inputs)
    if restoring: restore_ledger(inputs, items)
    pins = tls_pins(inputs, addresses)
    state = json.loads(private_file(context['stateFile']).read_text())
    check(set(state['users']) >= {'owner', 'reader'})
    if restoring and key[0] != 'matrix-authentication-service':
        check(all(state['users'][who].get('recoveryKey') for who in ('owner', 'reader')))
    save(directory / 'state.json', state)
    tools = context['tools']
    java, chromium, probe = (tool(tools[k]) for k in ('java', 'chromium', 'probe'))
    check(tools['probe']['sha256'] == PROBE_SHA256, 'Unrecognized Matrix feature driver')
    jars = [tool(jar) for jar in tools['jars']]
    check(len(jars) == 4 and len(set(jars)) == 4)
    values = {'qualified': True, 'directory': str(directory), 'invocationId': invocation['invocationId'], 'serviceId': key[0],
              'sourceOracle': source['feature'] if source else None, 'chromium': chromium,
              'hosts': ', '.join('MAP ' + host + ' ' + ip for host, ip in addresses.items()) + ', MAP * ~NOTFOUND', 'pins': pins}
    command = ['/usr/bin/sudo', '-n', '/usr/bin/nsenter', '--target=' + str(items['element']['State']['Pid']), '--net',
               '--setuid=' + str(os.getuid()), '--setgid=' + str(os.getgid()), java,
               '-Djava.io.tmpdir=' + str(directory), '--class-path', ':'.join(jars), probe]
    # No shell, inherited credentials, automatic download, or effect retry.
    completed = subprocess.run(command, input=json.dumps(values), capture_output=True, text=True, timeout=900,
                               env={'PATH': '/usr/bin:/bin', 'HOME': str(directory), 'TMPDIR': str(directory),
                                    'PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD': '1'})
    check(completed.returncode == 0 and len(completed.stdout) <= 1048576, 'Native Matrix workflow failed; reconcile retained state')
    observed = json.loads(completed.stdout)
    check(observed['invocationId'] == invocation['invocationId'])
    if key[0] == 'matrix-authentication-service':
        observed['subject-binding'] = mas_subjects(manifest['name'], observed['oracle']['subjects'])
    if key == ('element', 'HEADLESS', 'NATIVE'):
        observed['encrypted-message'] = observed.get('encrypted-room-history') is True
        observed['attachment-readback'] = observed.get('media-authorization') is True
    check(all(observed.get(name) is True for name in ASSERTIONS[key]), 'Missing native semantic assertion')
    # Reobserve after browser effects; a source resume or bootstrap change invalidates the result.
    current, _ = topology(manifest, binding['generationId'], source)
    if restoring: restore_ledger(inputs, current)
    check(digest(manifest_path) == context['manifest']['sha256'])
    for entry in [tools[k] for k in ('java', 'chromium', 'probe')] + tools['jars']:
        tool(entry)
    oracle = source if restoring else {'feature': observed['oracle'], 'sourceDeployment': manifest['name'],
                                       'sourceContainers': {p: item['Id'] for p, item in items.items()}}
    if restoring:
        check(observed['oracle'] == source['feature'], 'Original install oracle changed')
    artifact = directory / 'matrix-observation.json'
    save(artifact, observed)
    artifacts = {artifact.name: digest(artifact)}
    if key[0] != 'matrix-authentication-service':
        screenshot = directory / 'qualified-recovered.png'
        check(screenshot.is_file() and not screenshot.is_symlink())
        screenshot.chmod(0o600); private_file(screenshot, 16 * 1024 * 1024)
        artifacts[screenshot.name] = digest(screenshot)
    save(result_path, {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
                      'assertions': {name: True for name in sorted(expected_assertions)},
                      'artifacts': artifacts, 'oracle': oracle})


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        execute(json.loads(private_file(args.request).read_text()), Path(args.result))
    except Exception as error:
        # Never print tokens, credentials, browser error bodies, or full exception values.
        raise SystemExit('Matrix adapter failed: ' + type(error).__name__) from None

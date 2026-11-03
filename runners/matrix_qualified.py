"""Invocation-bound Matrix adapters. All effects are explicit; failure is never retried.

Context: manifest {path,sha256}, stateFile (private synthetic enrolled credential state),
inputsDirectory (prepared inputs), tools {java,chromium,probe,jars:[...]}, each tool
{path,sha256}. Native Podman inspection uses the fixed project runtime namespace.
RESTORE additionally uses independently retained sourceOracle from the shared runner.
"""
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

PODMAN = ['/usr/bin/sudo', '-n', '/usr/bin/podman', '--remote=false',
          '--root=/mnt/media/p0-v3/release-runtime/graph', '--runroot=/run/p0-v3-release-runtime/store',
          '--network-config-dir=/mnt/media/p0-v3/release-runtime/network-config']
HASH = re.compile(r'[a-f0-9]{64}')
PROBE_SHA256 = 'd15c1aca7d43b59ebe6d873ab7bb366b8a2cc66fc8dd05ad4e0605d7ddcd27d3'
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


def inspect(name, process):
    data = run_json(PODMAN + ['inspect', 'p0v3-live-' + name + '-' + process])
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
    statement = ('SELECT u.username,l.subject,l.upstream_oauth_provider_id::text,u.user_id::text,u.can_request_admin '
                 'FROM users u JOIN upstream_oauth_links l ON l.user_id=u.user_id ORDER BY u.username')
    result = subprocess.run(PODMAN + ['exec', '--user', '999', 'p0v3-live-' + deployment + '-postgres',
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


def execute(request, result_path):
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

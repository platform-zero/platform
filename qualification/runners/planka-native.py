#!/usr/bin/python3
"""Invocation-bound Planka project/card/comment workflow; no lifecycle writes or retries.

Credentials are preprovisioned synthetic owner/outsider principals. RESTORE reads the
original oracle only. Native runtime audit establishes initializer retirement and
private source/target isolation; API health or caller booleans never satisfy them.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
import socket
import subprocess
import urllib.error
import urllib.parse
import urllib.request


def require(value, message):
    if not value:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON key')
        result[key] = value
    return result


def private(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path, 'Noncanonical input')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
                info.st_uid == os.getuid() and info.st_nlink == 1 and info.st_size <= 4 * 1024 * 1024, 'Unsafe input')
        data = os.read(fd, 4 * 1024 * 1024 + 1)
        require(len(data) <= 4 * 1024 * 1024, 'Oversized input')
        return data
    finally:
        os.close(fd)


def save(path, value):
    data = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return hashlib.sha256(data).hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, origin, ca, acceptance_cookie=None, bridge=None):
        uri = urllib.parse.urlsplit(origin)
        require(uri.scheme == 'https' and uri.hostname == 'planka.datamancy.net' and
                uri.port in (None, 443) and uri.path in ('', '/') and not uri.query and
                not uri.fragment and not uri.username and not uri.password, 'Exact approved HTTPS origin required')
        self.origin = origin.rstrip('/')
        tls = ssl.create_default_context(cadata=private(ca).decode('ascii'))
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        if bridge is not None:
            require(bridge['originalHost'] == 'planka.datamancy.net' and bridge['port'] == 443 and
                    bridge['caFile'] == ca and all(re.fullmatch('[a-f0-9]{64}', bridge[key]) for key in
                        ('sourceStoppedProofSha256', 'targetIsolationProofSha256')) and
                    bridge['sourceStoppedProofSha256'] != bridge['targetIsolationProofSha256'] and
                    re.fullmatch('[a-z][a-z0-9-]{0,39}', bridge['clientNetwork']),
                    'Native Planka restored bridge lacks source stop and isolated target')
            address = ipaddress.ip_address(bridge['address'])
            require(address.version == 4 and address.is_private and not address.is_loopback and
                    not address.is_link_local, 'Planka bridge must be a private numeric endpoint')
            class ScopedConnection(http.client.HTTPSConnection):
                def connect(self):
                    raw = socket.create_connection((str(address), 443), self.timeout)
                    try:
                        self.sock = self._context.wrap_socket(raw, server_hostname='planka.datamancy.net')
                    except BaseException:
                        raw.close()
                        raise
            class ScopedHandler(urllib.request.HTTPSHandler):
                def https_open(self, request):
                    return self.do_open(lambda host, **kwargs: ScopedConnection(host, context=tls, **kwargs), request)
            transport = ScopedHandler()
        else:
            transport = urllib.request.HTTPSHandler(context=tls)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), transport, NoRedirect())
        self.tokens = {}
        self.cookie = None
        if acceptance_cookie:
            token = private(acceptance_cookie).decode('ascii').strip()
            require(re.fullmatch('[a-f0-9]{64}', token), 'Invalid acceptance cookie')
            self.cookie = '__Host-p0v3_acceptance=' + token

    def request(self, path, role=None, body=None, method='GET'):
        require(path.startswith('/') and not path.startswith('//') and not any(c in path for c in '\\?#\r\n'), 'Invalid API path')
        headers = {'Accept': 'application/json'}
        if role:
            headers['Authorization'] = 'Bearer ' + self.tokens[role]
        if self.cookie:
            headers['Cookie'] = self.cookie
        data = None
        if body is not None:
            data = json.dumps(body, allow_nan=False).encode()
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(self.origin + '/api' + path, data=data, headers=headers, method=method)
        try:
            response = self.opener.open(request, timeout=25)
        except urllib.error.HTTPError as failure:
            response = failure
        with response:
            data = response.read(2097153)
            require(len(data) <= 2097152, 'Response bound exceeded')
            return response.status, json.loads(data, object_pairs_hook=unique) if data else {}

    def api(self, path, role='owner', body=None, method='GET'):
        status, data = self.request(path, role, body, method)
        require(status in (200, 201), 'Planka API refused semantic operation')
        return data

    def login(self, credentials):
        require(set(credentials) == {'owner', 'outsider'} and credentials['owner']['username'] != credentials['outsider']['username'], 'Distinct principals required')
        for role, credential in credentials.items():
            require(set(credential) == {'username', 'password'} and all(isinstance(v, str) and v for v in credential.values()), 'Invalid principal')
            status, value = self.request('/access-tokens', body={'emailOrUsername': credential['username'], 'password': credential['password']}, method='POST')
            # Terms, enrollment and reset are provisioning, not a qualified login fallback.
            require(status in (200, 201) and isinstance(value.get('item'), str) and value['item'], 'Preprovisioned login required')
            self.tokens[role] = value['item']


def fixture(client, invocation_id):
    name = 'p0v3-' + hashlib.sha256(invocation_id.encode()).hexdigest()[:20]
    project = client.api('/projects', body={'type': 'private', 'name': name}, method='POST')['item']
    board = client.api('/projects/' + project['id'] + '/boards', body={'name': name, 'position': 65536}, method='POST')['item']
    todo = client.api('/boards/' + board['id'] + '/lists', body={'type': 'active', 'name': 'Todo', 'position': 65536}, method='POST')['item']
    done = client.api('/boards/' + board['id'] + '/lists', body={'type': 'closed', 'name': 'Done', 'position': 131072}, method='POST')['item']
    card = client.api('/lists/' + todo['id'] + '/cards', body={'type': 'project', 'name': name, 'position': 65536,
        'description': 'Synthetic invocation-bound restore fixture'}, method='POST')['item']
    comment = 'Retained comment ' + name
    created = client.api('/cards/' + card['id'] + '/comments', body={'text': comment}, method='POST')['item']
    moved = client.api('/cards/' + card['id'], body={'listId': done['id'], 'position': 65536}, method='PATCH')['item']
    require(moved['listId'] == done['id'], 'Card move failed')
    return {'projectId': project['id'], 'boardId': board['id'], 'cardId': card['id'], 'doneListId': done['id'],
            'commentId': created['id'], 'name': name, 'description': card['description'], 'comment': comment}


def readback(client, oracle):
    require(set(oracle) == {'projectId', 'boardId', 'cardId', 'doneListId', 'commentId', 'name', 'description', 'comment'}, 'Invalid source oracle')
    require(all(re.fullmatch('[0-9]+', oracle[key]) for key in ('projectId', 'boardId', 'cardId', 'doneListId', 'commentId')), 'Invalid historical identity')
    project = client.api('/projects/' + oracle['projectId'])['item']
    board = client.api('/boards/' + oracle['boardId'])['item']
    card = client.api('/cards/' + oracle['cardId'])['item']
    comments = client.api('/cards/' + oracle['cardId'] + '/comments')['items']
    denied = [client.request(path, 'outsider')[0] in (403, 404) for path in
              ('/projects/' + oracle['projectId'], '/boards/' + oracle['boardId'], '/cards/' + oracle['cardId'])]
    return {'board-card-history': project.get('name') == oracle['name'] and board.get('name') == oracle['name'] and
            board.get('projectId') == oracle['projectId'] and card.get('boardId') == oracle['boardId'] and
            card.get('name') == oracle['name'] and card.get('description') == oracle['description'],
            'moved-list': card.get('listId') == oracle['doneListId'],
            'comment-readback': any(c.get('id') == oracle['commentId'] and c.get('text') == oracle['comment'] for c in comments),
            'authorization-denial': all(denied)}


def restored_runtime(context, generation, run=subprocess.run):
    """Pinned controller observation, not a caller-authored runtime-success receipt."""
    controller = context['controller']
    root = Path(controller['root'])
    require(re.fullmatch('[a-f0-9]{64}', controller['sha256']) and root == Path('/mnt/media/p0-v3/runtime-supervision/releases') / controller['sha256'], 'Canonical controller required')
    require(root.resolve() == root and root.stat().st_uid == 0 and stat.S_IMODE(root.stat().st_mode) == 0o755, 'Unsafe controller root')
    descriptor = root / 'controller.json'
    require(not descriptor.is_symlink() and descriptor.stat().st_uid == 0 and stat.S_IMODE(descriptor.stat().st_mode) == 0o644 and descriptor.stat().st_nlink == 1, 'Unsafe controller descriptor')
    descriptor_bytes = descriptor.read_bytes()
    require(len(descriptor_bytes) <= 1048576 and hashlib.sha256(descriptor_bytes).hexdigest() == controller['sha256'], 'Controller descriptor differs')
    pins = json.loads(descriptor_bytes, object_pairs_hook=unique)
    require(isinstance(pins, dict) and 2 <= len(pins) <= 32 and all(re.fullmatch('(bin|lib)/[A-Za-z0-9_.-]+', key) for key in pins), 'Controller closure required')
    require('bin/p0-v3-platform' in pins and 'lib/p0-v3-platform.jar' in pins, 'Wrong controller application')
    observed = {}
    for path in sorted(root.rglob('*')):
        require(not path.is_symlink(), 'Linked controller file')
        if path.is_dir():
            require(path.name in ('bin', 'lib') and path.parent == root and path.stat().st_uid == 0 and stat.S_IMODE(path.stat().st_mode) == 0o755, 'Unknown controller directory')
        elif path != descriptor:
            info = path.stat()
            require(info.st_uid == 0 and info.st_nlink == 1 and not (info.st_mode & 0o022), 'Writable controller')
            observed[str(path.relative_to(root))] = {'mode': stat.S_IMODE(info.st_mode), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    require(observed == pins and json.dumps(observed, separators=(',', ':'), sort_keys=True).encode() == descriptor_bytes, 'Controller closure differs')
    bundle_bytes = private('/mnt/media/p0-v3/release-generations/' + generation + '/bundle.json')
    require(hashlib.sha256(bundle_bytes).hexdigest() == context['bundleSha256'], 'Restore bundle changed')
    bundle = json.loads(bundle_bytes, object_pairs_hook=unique)
    require(bundle['request']['id'] == generation and bundle['request'].get('store') == 'CANONICAL_V2',
            'Wrong native restored cohort')
    if bundle.get('ownedUpdate') is not None:
        update = bundle['ownedUpdate']
        lineage = update['snapshot']
        intent = update['intent']
        require(bundle.get('ownership') is not None and bundle.get('recoverySourceKopia') is None and
                intent['targetGeneration'] == generation and intent['source']['id'] == context['sourceGeneration'] and
                intent['source']['bundleSha256'] == lineage['bundleSha256'] and
                lineage['id'] == context['snapshotId'] and lineage['generation'] == context['sourceGeneration'],
                'Owned update lacks original source and held Kopia lineage')
    else:
        require(bundle.get('ownership') is None and bundle.get('recoverySourceKopia') is not None,
                'Private Kopia recovery required')
        lineage = bundle['recoverySourceKopia']
        require(lineage['generation'] == context['sourceGeneration'] and lineage['snapshotId'] == context['snapshotId'],
                'Original snapshot lineage required')
    def audit(identifier, digest):
        result = run([str(root / 'bin/p0-v3-platform'), 'release', 'generation-audit', identifier, digest],
                     capture_output=True, text=True, timeout=120, check=False, env={'PATH': '/usr/bin:/bin', 'JAVA_HOME': '/usr/lib/jvm/java-21-openjdk-amd64'})
        require(result.returncode == 0 and len(result.stdout) <= 4 * 1024 * 1024, 'Native runtime audit failed')
        return json.loads(result.stdout.splitlines()[0], object_pairs_hook=unique)
    target = audit(generation, context['bundleSha256'])
    source = audit(lineage['generation'], lineage['bundleSha256'])
    expected = {m['member']['name']: m for m in bundle['members']}
    require(len(target['members']) == len(expected) and {m['name'] for m in target['members']} == set(expected), 'Restore cohort differs')
    for member in target['members']:
        pin = expected[member['name']]
        require(member['fingerprint'] == pin['runtimeFingerprint'] and all(not p.get('oneShot', False) for p in pin['spec']['processes']), 'Bootstrap process remains')
        require({s['id'] for s in member['statuses']} == {p['id'] for p in pin['spec']['processes']}, 'Unknown process')
    require(source['members'] and all(m.get('maintenanceId') and all(s['state'] in ('exited', 'completed') and s.get('exitCode') in (0, 143)
            for s in m['statuses']) for m in source['members']), 'Source is not held isolated')
    return {'restore-isolation': True, 'bootstrap-not-replayed': True}


def execute(request, client_factory=Client, runtime_check=restored_runtime):
    invocation = request['invocation']
    require(request['schemaVersion'] == 1 and invocation['serviceId'] == 'planka' and invocation['surface'] == 'HEADLESS' and
            invocation['variant'] == 'NATIVE' and invocation['journey'] == 'workflow', 'Wrong native invocation')
    binding = invocation['binding']
    require(re.fullmatch('q-[a-f0-9]{12}', binding['generationId']) and binding['phase'] in ('INSTALL', 'RESTORE'), 'Invalid execution binding')
    required = invocation['requiredAssertions']
    allowed = {'board-card-history', 'moved-list', 'comment-readback', 'authorization-denial'}
    if binding['phase'] == 'RESTORE':
        allowed |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
    require(len(required) == len(set(required)) and required and set(required) <= allowed, 'Unsupported semantic assertion')
    require((request.get('sourceOracle') is None) == (binding['phase'] == 'INSTALL'), 'Oracle phase mismatch')
    context = request['context']
    credentials = json.loads(private(context['credentials']), object_pairs_hook=unique)
    require(request['url'] in (None, 'https://planka.datamancy.net/') and
            context['origin'] == 'https://planka.datamancy.net/', 'Foreign native Planka origin')
    if binding['phase'] == 'RESTORE':
        require('bridge' in context, 'Restored native Planka requires restricted original-SNI bridge')
        client = client_factory(request['url'] or context['origin'], context['caFile'],
                                context.get('acceptanceCookie'), context['bridge'])
    else:
        require('bridge' not in context, 'INSTALL may not redirect original Planka origin')
        client = client_factory(request['url'] or context['origin'], context['caFile'], context.get('acceptanceCookie'))
    client.login(credentials)
    if binding['phase'] == 'INSTALL':
        require(request.get('sourceOracle') is None, 'INSTALL cannot use restored oracle')
        oracle = fixture(client, invocation['invocationId'])
    else:
        oracle = request['sourceOracle']
        require(isinstance(oracle, dict), 'Original source oracle required')
    assertions = readback(client, oracle)
    if binding['phase'] == 'RESTORE':
        assertions['source-oracle-readback'] = all(assertions.values())
        assertions.update(runtime_check(context, binding['generationId']))
    require(set(required) <= set(assertions), 'Missing observed semantic assertion')
    return {name: assertions[name] for name in required}, oracle


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    request = json.loads(private(args.request), object_pairs_hook=unique)
    assertions, oracle = execute(request)
    directory = Path(request['artifactDirectory'])
    require(directory.is_absolute() and directory.resolve() == directory and directory.stat().st_uid == os.getuid() and
            stat.S_IMODE(directory.stat().st_mode) == 0o700, 'Private artifact directory required')
    artifact = 'planka-observation.json'
    digest = save(directory / artifact, {'assertions': assertions, 'oracle': oracle})
    save(args.result, {'schemaVersion': 1, 'invocationId': request['invocation']['invocationId'],
        'assertions': assertions, 'artifacts': {artifact: digest}, 'oracle': oracle})
    return 0 if all(assertions.values()) else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, KeyError, OSError, TimeoutError, subprocess.SubprocessError):
        raise SystemExit('Planka native workflow refused; retain original invocation, never retry effects')

#!/usr/bin/python3
"""Selected r10 private ntfy original notification and scoped-grant native journey."""
if not __debug__:
    raise SystemExit('Optimized Python refused before effects')
import argparse
import hashlib
import html
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import sys
import time
import a08_collaboration as proofs

HASH = re.compile(r'[a-f0-9]{64}\Z')
NATIVE = 'ntfy-native.datamancy.net'
WEB = 'ntfy.datamancy.net'


def need(value, message='Missing selected r10 ntfy authority'):
    if not value:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def case_local(name):
    path = Path(name)
    need(path.is_absolute() and '..' not in path.parts, 'Unbound ntfy input path')
    if os.environ.get('P0V3_QCLIENT_INVOCATION_ID') and path.parent.name == 'owner-proofs':
        case = '--'.join((os.environ.get('P0V3_CASE_ID', ''),
                         os.environ.get('P0V3_CASE_JOURNEY', ''),
                         os.environ.get('P0V3_CASE_SURFACE', '').lower(),
                         os.environ.get('P0V3_CASE_VARIANT', '').lower()))
        need(path.parent == Path('/case/owner-proofs') or
             (case == 'ntfy--workflow--' + os.environ.get('P0V3_CASE_SURFACE', '').lower() +
              '--' + os.environ.get('P0V3_CASE_VARIANT', '').lower() and
              path.parent.parent.name == case),
             'Foreign ntfy owner-proof path cannot alias this QClient case')
        return Path('/case/owner-proofs') / path.name
    return path


def private(name, limit=65536):
    path = case_local(name)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
             stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.getuid() and
             0 < info.st_size <= limit, 'Unsealed ntfy source input')
        data = os.read(fd, limit + 1)
        need(len(data) == info.st_size)
        return data
    finally:
        os.close(fd)


def startup_request(request):
    """Shared typed receipt reads the exact owner-projected files inside QClient."""
    context = request['context'].copy()
    if os.environ.get('P0V3_QCLIENT_INVOCATION_ID'):
        for field in ('restoreStartupReceiptFile', 'sourceOracleFile'):
            source = Path(context[field])
            need(source.parent.name == 'owner-proofs')
            context[field] = str(case_local(source))
    return dict(request, context=context)


def sealed(context, field, maximum=65536):
    data = private(context[field + 'File'], maximum)
    need(HASH.fullmatch(context[field + 'Sha256']) and
         digest(data) == context[field + 'Sha256'], 'Ntfy owner source digest changed')
    return data


def binding(request, manifest, host):
    invocation = request['invocation']; context = request['context']
    phase = invocation['binding']['phase']
    need(invocation['serviceId'] == 'ntfy' and phase in ('INSTALL', 'RESTORE') and
         context['originalGenerationId'].startswith('q-') and
         (phase == 'RESTORE' or context['originalGenerationId'] == invocation['binding']['generationId']) and
         host == (WEB if invocation['surface'] == 'WEB' else NATIVE) and
         manifest['name'] == invocation['binding']['generationId'] + '-v2' and
         manifest['store'] == 'CANONICAL_V2' and
         context['manifest']['sha256'] == digest(private(context['manifest']['path'], 4194304)) and
         context['selectedR10Graph']['manifestSha256'] ==
             manifest['fragmentBinding']['resources']['fragments/v3/canonical/r10/manifest.yaml'] and
         context['selectedR10Graph']['indexSha256'] ==
             manifest['fragmentBinding']['resources']['fragments/v3/canonical/r10/index.yaml'] and
         manifest['fragmentBinding']['recipe'] == context['canonicalRecipe'] == 'canonical-shared-core-v3' and
         manifest['fragmentBinding']['phase'] == phase and
         any(p['id'] == 'ntfy' for p in manifest['processes']) and
         set(context['selectedR10Graph']) == {'indexSha256', 'manifestSha256'} and
         all(HASH.fullmatch(h) for h in context['selectedR10Graph'].values()),
         'Generation did not bind the selected r10 ntfy process')
    grant_bytes = sealed(context, 'ntfyOriginalGrant')
    grants = json.loads(grant_bytes)
    need(set(grants) == {'schemaVersion', 'ssoToken', 'ssoHash', 'ssoPassword',
                        'publisherToken', 'publisherHash', 'publisherPassword',
                        'ownerToken', 'ownerHash', 'ownerPassword'} and
         grants['schemaVersion'] == 1 and
         all(re.fullmatch(r'[a-f0-9]{64}', grants[k]) for k in
             ('ssoPassword', 'publisherPassword', 'ownerPassword')) and
         all(re.fullmatch(r'tk_[A-Za-z0-9]{32}', grants[k]) for k in
             ('ssoToken', 'publisherToken', 'ownerToken')) and
         len({grants[k] for k in ('ssoToken', 'publisherToken', 'ownerToken')}) == 3,
         'Selected original ntfy principals are not FreshNtfyCustody')
    config = sealed(context, 'ntfySealedConfig')
    need(b'auth-default-access: deny-all' in config and
         b'ntfy-owner:p0-owner-*:read-write' in config and
         b'ntfy-publisher:webservices-alerts:write-only' in config and
         b'ntfy-sso:p0-owner-*:deny' in config and
         all(token.encode() in config for token in
             (grants['ssoToken'], grants['ownerToken'], grants['publisherToken'])),
         'Restored sealed original scoped grant not in actual ntfy configuration')
    ca = sealed(context, 'ntfyCa')
    need(HASH.fullmatch(context['ntfyLeafSha256']) and
         context['ntfySelectedHost'] == host and
         context['ntfyOriginalGrantSha256'] == context['originalNtfyGrantSha256'] and
         context['ntfySealedConfigSha256'] == context['originalNtfyConfigSha256'],
         'Original grant or TLS authority was replaced on restore')
    return grants, ca.decode('ascii')


class _PrivateConnection(http.client.HTTPSConnection):
    def __init__(self, host, address, ca, leaf):
        tls = ssl.create_default_context(cadata=ca)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        super().__init__(host, port=443, timeout=15, context=tls)
        self.address, self.leaf = address, leaf

    def connect(self):
        sock = socket.create_connection((self.address, 443), timeout=15)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
            need(digest(self.sock.getpeercert(binary_form=True)) == self.leaf,
                 'Current private Caddy leaf is not owner-pinned')
        except BaseException:
            sock.close()
            raise


class Client:
    def __init__(self, context, host, ca, phase):
        need(context['ntfySelectedHost'] == host)
        endpoint = context['ntfyScopedAddress']
        if phase == 'RESTORE':
            bridge = context['bridge']
            need(bridge['originalHost'] == host and bridge['port'] == 443 and
                 bridge['isolationProofSha256'] == context['targetIsolationProofSha256'] and
                 bridge['address'] == endpoint, 'No isolated original-host restore route')
        else:
            need(phase == 'INSTALL' and 'bridge' not in context)
        address = ipaddress.ip_address(endpoint)
        need(address.version == 4 and address.is_private and not address.is_loopback and
             not address.is_link_local and not address.is_unspecified)
        self.host, self.address, self.ca, self.leaf = host, endpoint, ca, context['ntfyLeafSha256']

    def call(self, method, path, token=None, body=None):
        need(method in ('GET', 'POST') and path.startswith('/') and not path.startswith('//') and
             re.fullmatch(r'/[a-zA-Z0-9/_?=&.-]{1,220}', path) and
             (body is None or isinstance(body, bytes) and len(body) <= 4096))
        headers = {'Accept': 'application/json', 'User-Agent': 'p0v3-ntfy-original/1'}
        if token is not None:
            need(re.fullmatch(r'tk_[A-Za-z0-9]{32}', token))
            headers['Authorization'] = 'Bearer ' + token
        connection = _PrivateConnection(self.host, self.address, self.ca, self.leaf)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            maximum = 1048576 if method == 'GET' else 4096
            payload = response.read(maximum + 1)
            location = response.getheader('Location')
            challenge = (token is None and self.host == WEB and method == 'GET' and
                         response.status in (302, 303) and location is not None and
                         (location.startswith('/oauth2/') or
                          location.startswith('https://auth.datamancy.net/')))
            need(len(payload) <= maximum and (not location or challenge) and
                 (response.status not in (302, 303) or challenge),
                 'ntfy response overflow or unapproved redirect')
            if challenge:
                # Go's redirect stub may echo the admitted Location. No page or
                # original notification content is permitted alongside the challenge.
                title = 'Found' if response.status == 302 else 'See Other'
                stub = f'<a href="{html.escape(location)}">{title}</a>.'
                need(payload.strip() in (b'', stub.encode()), 'Unexpected anonymous challenge body')
                payload = b''
            return response.status, payload
        finally:
            connection.close()


def message(client, topic, token, expected_id, expected_body, expires):
    need(re.fullmatch(r'[a-z0-9-]{4,80}', topic))
    status, body = client.call('GET', '/' + topic + '/json?poll=1&since=all', token)
    need(status == 200, 'Original ntfy message readback denied')
    found = []
    for line in body.splitlines():
        item = json.loads(line)
        if (item.get('id') == expected_id and item.get('topic') == topic and
                item.get('message') == expected_body and item.get('expires') == expires):
            found.append(item)
    need(len(found) == 1, 'Original event ID/topic/content not retained exactly')
    return digest(body)


def denial_body(status, payload):
    """A refusal carrying an event (even with HTTP 403) is disclosure, not denial."""
    need(type(payload) is bytes and len(payload) <= 1024, 'Unexpected ntfy denial body')
    if not payload.strip():
        return
    expected = {401: (40101, 'unauthorized'), 403: (40301, 'forbidden')}.get(status)
    need(expected is not None, 'Unexpected ntfy denial body')
    # Match only the selected stock error envelope; a prefix, duplicate JSON
    # key or extra record must not hide a disclosed value. Do not log the body.
    try:
        pairs = json.loads(payload, object_pairs_hook=lambda p: p)
        fields = dict(pairs)
    except (TypeError, ValueError, UnicodeError):
        raise ValueError('Unexpected ntfy denial body') from None
    need(len(pairs) == len(fields) and fields == {'code': expected[0], 'http': status, 'error': expected[1]}
         and payload.lstrip().startswith(b'{'), 'Unexpected ntfy denial body')


def authenticated_denial(client, topic, token):
    """Exercise an actual different sealed principal, not anonymous/redirect denial."""
    need(re.fullmatch(r'[a-z0-9-]{4,80}', topic) and
         isinstance(token, str) and re.fullmatch(r'tk_[A-Za-z0-9]{32}', token),
         'Outsider must carry an original scoped bearer')
    status, payload = client.call('GET', '/' + topic + '/json?poll=1&since=all', token)
    need(status in (401, 403), 'Authenticated outsider read original notification')
    denial_body(status, payload)
    return status


def oracle_input(oracle, context, phase, surface, generation):
    need(isinstance(oracle, dict) and set(oracle) == {'topic', 'message', 'eventId',
         'expires', 'originalGenerationId', 'originalNtfyGrantSha256', 'originalNtfyConfigSha256'} and
         re.fullmatch(r'q-[a-f0-9]{12}', oracle['originalGenerationId']) and
         oracle['originalGenerationId'] == context['originalGenerationId'] and
         re.fullmatch(r'[A-Za-z0-9]{1,64}', oracle['eventId']) and
         isinstance(oracle['message'], str) and len(oracle['message']) <= 240 and
         oracle['message'].startswith('p0v3 original ') and
         ((surface == 'WEB' and oracle['topic'] == 'webservices-alerts') or
          (surface != 'WEB' and isinstance(oracle['topic'], str) and
           re.fullmatch(r'p0-owner-[a-z0-9]{4,40}', oracle['topic']))) and
         type(oracle['expires']) is int and oracle['expires'] > time.time() and
         oracle['originalNtfyGrantSha256'] == context['ntfyOriginalGrantSha256'] and
         oracle['originalNtfyConfigSha256'] == context['ntfySealedConfigSha256'] and
         (phase == 'INSTALL' or oracle['originalGenerationId'] != generation),
         'Original notification is not same-owner retained event/grant')
    return oracle


def intent(root, phase, invocation, topic, body):
    path = root / ('ntfy-' + phase.lower() + '-publish.intent.json')
    payload = json.dumps({'invocationId': invocation, 'topic': topic,
        'bodySha256': digest(body), 'operation': 'POST_ONCE'}, sort_keys=True).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, payload); os.fsync(fd)
    finally:
        os.close(fd)
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return digest(payload)

ASSERTIONS = ['authenticated-delivery', 'authorization-denial', 'expiry-semantics', 'historical-message']
RESTORE = ['source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed']


def run(request):
    invocation = request['invocation']; context = request['context']
    phase = invocation['binding']['phase']
    need(invocation['surface'] == 'HEADLESS' and invocation['variant'] == 'NATIVE' and
              invocation['journey'] == 'workflow' and
              request['url'] == 'https://' + NATIVE + '/')
    root = Path(request['artifactDirectory'])
    need(root.is_absolute() and root.is_dir())
    manifest = json.loads(private(context['manifest']['path'], 4194304))
    grants, ca = binding(request, manifest, NATIVE)
    client = Client(context, NATIVE, ca, phase)
    if phase == 'INSTALL':
        topic = 'p0-owner-' + digest(invocation['invocationId'].encode())[:24]
        body = 'p0v3 original notification ' + invocation['invocationId']
        need(len(topic) <= 80)
        intent(root, phase, invocation['invocationId'], topic, body.encode())
        status, payload = client.call('POST', '/' + topic, grants['ownerToken'], body.encode())
        need(status == 200 and len(payload) <= 4096, 'Original notification send uncertain')
        event = json.loads(payload)
        need(event['topic'] == topic and event['message'] == body and
                  re_id(event['id']), 'Original send receipt is not ntfy event identity')
        event_id = event['id']
        need(type(event.get('expires')) is int and event['expires'] > time.time() + 3600,
                  'Original notification lacks durable retention')
        oracle = {'topic': topic, 'message': body, 'eventId': event_id, 'expires': event['expires'],
                  'originalGenerationId': invocation['binding']['generationId'],
                  'originalNtfyGrantSha256': context['ntfyOriginalGrantSha256'],
                  'originalNtfyConfigSha256': context['ntfySealedConfigSha256']}
    else:
        oracle = request['sourceOracle']
        need(set(oracle) == {'topic', 'message', 'eventId', 'expires', 'originalGenerationId',
                                  'originalNtfyGrantSha256', 'originalNtfyConfigSha256'} and
                  oracle['originalGenerationId'] != invocation['binding']['generationId'] and
                  oracle['originalNtfyGrantSha256'] == context['ntfyOriginalGrantSha256'] and
                  oracle['originalNtfyConfigSha256'] == context['ntfySealedConfigSha256'] and
                  re_id(oracle['eventId']))
        oracle_input(oracle, context, phase, invocation['surface'],
                          invocation['binding']['generationId'])
        proofs.startup(request, oracle, set())
    oracle_input(oracle, context, phase, invocation['surface'],
                      invocation['binding']['generationId'])
    need(type(oracle['expires']) is int and oracle['expires'] > time.time(),
              'Original notification expired before historical readback')
    readback = message(client, oracle['topic'], grants['ownerToken'],
                            oracle['eventId'], oracle['message'], oracle['expires'])
    # The distinct, genuine browser grant cannot read this owner event.
    # The owner also cannot read the separate publisher-only topic.
    authenticated_denial(client, oracle['topic'], grants['ssoToken'])
    authenticated_denial(client, 'webservices-alerts', grants['ownerToken'])
    no_auth, denied = client.call('GET', '/' + oracle['topic'] + '/json?poll=1&since=all')
    need(no_auth in (401, 403), 'Anonymous original notification read allowed')
    denial_body(no_auth, denied)
    assertions = set(ASSERTIONS) | (set(RESTORE) if phase == 'RESTORE' else set())
    need(assertions == set(invocation['requiredAssertions']))
    evidence = {'eventId': oracle['eventId'], 'topic': oracle['topic'], 'expires': oracle['expires'],
                'originalReadbackSha256': readback,
                'originalNtfyGrantSha256': context['ntfyOriginalGrantSha256']}
    raw = json.dumps(evidence, sort_keys=True).encode()
    path = root / 'ntfy-native-readback.json'
    with path.open('xb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'assertions': {key: True for key in sorted(assertions)},
            'artifacts': {path.name: digest(raw)}, 'oracle': oracle}


def re_id(value):
    return isinstance(value, str) and 1 <= len(value) <= 40 and value.isalnum()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        outcome = run(json.loads(private(args.request, 1048576)))
        with open(args.result, 'x', encoding='utf-8') as result:
            json.dump(outcome, result, sort_keys=True)
            result.flush(); os.fsync(result.fileno())
    except Exception as exc:
        print('Selected r10 ntfy native refused: ' + type(exc).__name__, file=sys.stderr)
        raise SystemExit(1)

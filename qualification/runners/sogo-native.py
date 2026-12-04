#!/usr/bin/python3
"""Original SOGo CalDAV/CardDAV/mail UI qualified source and cold readback.

No writes on RESTORE. DAV PUT and browser draft creation have O_EXCL/fsynced
intents before the first effect; lost acknowledgements never trigger a retry.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import time
from urllib.parse import quote

ORIGIN = 'https://groupware.datamancy.net'
NATIVE = {'attachment-download', 'authorization-denial', 'calendar-contact', 'draft-readback', 'keyboard-compose'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
PODMAN = ['/usr/bin/sudo', '-n', '/usr/bin/podman', '--remote=false',
          '--module=/mnt/media/p0-v3/runtime-stores/canonical-v2/containers.conf',
          '--root=/mnt/media/p0-v3/runtime-stores/canonical-v2/graph',
          '--runroot=/run/p0-v3-canonical-v2/store',
          '--network-config-dir=/mnt/media/p0-v3/runtime-stores/canonical-v2/networks']
HEX = re.compile(r'[0-9a-f]{64}\Z')


def need(value, reason='Original SOGo mail/DAV observation incomplete'):
    if not value:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source(path, limit=1048576):
    file = Path(path)
    need(file.is_absolute() and file.resolve() == file)
    fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
             info.st_uid == os.getuid() and info.st_nlink == 1 and info.st_size <= limit)
        data = handle.read(limit + 1)
        need(len(data) == info.st_size)
        return data


def durable(path, document):
    file = Path(path)
    data = json.dumps(document, sort_keys=True, separators=(',', ':')).encode()
    need(file.parent.is_dir() and stat.S_IMODE(file.parent.stat().st_mode) == 0o700 and
         file.parent.stat().st_uid == os.getuid())
    fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(data); handle.flush(); os.fsync(handle.fileno())
    directory = os.open(file.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return sha(data)


def observed_client(context, generation):
    need(re.fullmatch(r'q-[0-9a-f]{12}', generation))
    manifest = json.loads(source(context['manifest']['path']))
    graph = context['selectedR9Graph']; binding = manifest['fragmentBinding']
    need(set(graph) == {'indexSha256', 'manifestSha256'} and
         all(HEX.fullmatch(value) for value in graph.values()) and
         manifest['name'] == generation + '-v2' and manifest['store'] == 'CANONICAL_V2' and
         binding['recipe'] == 'canonical-shared-core-v3' and
         binding['phase'] == context['phase'] and
         binding['resources']['fragments/v3/canonical/r9/index.yaml'] == graph['indexSha256'] and
         binding['resources']['fragments/v3/canonical/r9/manifest.yaml'] == graph['manifestSha256'] and
         'fragments/v3/sogo/r2/fragment.yaml' in binding['resources'] and
         sha(source(context['manifest']['path'])) == context['manifest']['sha256'],
         'Original SOGo case differs from selected r9 graph/phase')
    processes = {entry['id']: entry for entry in manifest['processes']}
    need('sogod' in processes and 'groupware' in processes and 'mail' in processes and
         'postgres' in processes and 'memcached' in processes)
    if context['phase'] == 'RESTORE':
        need('sogo-db-init' not in processes, 'Original SQL initializer still has restored authority')
    # QClient has no host Podman/sudo. The owner must copy its POST-START native
    # actor observation and hash-bind it in this case's actual QClient gate.
    proof_file = Path(context['selectedNativeObservationFile'])
    need(proof_file.name == 'selected-native-observation.json' and
         proof_file.parent == Path(context['artifactDirectory']) and
         proof_file.is_absolute() and proof_file.resolve() == proof_file)
    proof_bytes = source(proof_file, 262144)
    proof = json.loads(proof_bytes)
    gate = json.loads(source(Path(context['artifactDirectory']) / 'qualification-client-gate.json', 65536))
    intent = json.loads(source(context['qualificationClientIntentFile'], 65536))
    native = json.loads(source(context['qualificationClientNativeFile'], 65536))
    policy_bytes = source(context['qualificationClientPolicyFile'], 65536)
    policy = json.loads(policy_bytes)
    need(gate['requestSha256'] == intent['requestSha256'] and
         gate['policySha256'] == sha(policy_bytes) and
         policy['generationId'] == generation and policy['invocationId'] == context['invocationId'] and
         policy['clientNetwork'] == 'qualification-web' and
         policy['containerId'] == native['containerId'] == gate['nativeContainerId'] and
         policy['containerPid'] == native['pid'] and
         policy['containerNetnsInode'] == native['netnsInode'] == os.stat('/proc/self/ns/net').st_ino and
         policy['caddyClientIp'] == context['hostTls']['address'] and
         gate['selectedNativeObservationSha256'] == sha(proof_bytes) and
         gate['nativeContainerId'] == proof['client']['Id'] and
         gate['invocationId'] == context['invocationId'] and
         proof['generationId'] == generation and proof['bundleSha256'] == context['bundleSha256'] and
         proof['manifestSha256'] == context['manifest']['sha256'] and
         proof['client']['netnsInode'] == os.stat('/proc/self/ns/net').st_ino and
         proof['client']['State']['Running'] is True and
         proof['client']['Config']['Labels']['io.p0v3.private-deployment'] == manifest['name'],
         'SOGo QClient did not receive owner-held native CID/netns observation')
    needed = {'sogod', 'groupware', 'mail', 'postgres', 'memcached', 'caddy'}
    need(set(proof['processes']) == needed)
    for process, item in proof['processes'].items():
        spec = processes[process]
        need(item['Name'].lstrip('/') == 'p0v3-live-' + manifest['name'] + '-' + process and
             item['Config']['Labels']['io.p0v3.private-deployment'] == manifest['name'] and
             item['Image'].removeprefix('sha256:') == spec['imageId'] and
             item['State']['Running'] is True and item['State']['Pid'] > 1 and
             set(item['NetworkSettings']['Networks']) ==
                {'p0v3-live-' + manifest['name'] + '-' + network for network in spec['networks']},
             'SOGo selected native member differs from owner post-start readback')
    client = proof['client']; caddy = proof['processes']['caddy']
    networks = set(client['NetworkSettings']['Networks'])
    need(len(networks) == 1 and networks <= set(caddy['NetworkSettings']['Networks']) and
         networks <= {'p0v3-live-' + manifest['name'] + '-' + network for network in manifest['networks']} and
         proof['clientNetworkInternal'] is True,
         'SOGo QClient must share one selected internal graph network with Caddy')
    net = next(iter(networks))
    need(caddy['NetworkSettings']['Networks'][net]['IPAddress'] == context['hostTls']['address'] and
         caddy['Config']['Labels']['io.p0v3.runtime-fingerprint'] == context['manifest']['runtimeFingerprint'])
    tls = context['hostTls']
    need(tls['originalHost'] == 'groupware.datamancy.net' and tls['port'] == 443 and
         HEX.fullmatch(tls['leafSha256']) and stat.S_IMODE(Path(tls['caFile']).stat().st_mode) == 0o600)
    # Core's actual current-CID SNI/PKIX result, not a historical ACME revision.
    receipt_file = Path(context['selectedServedLeafReceiptFile'])
    receipt_bytes = source(receipt_file, 8192)
    record = json.loads(receipt_bytes)
    need(receipt_file.name == 'selected-served-leaf.json' and
         receipt_file.parent == Path(context['artifactDirectory']) and
         receipt_file.is_absolute() and receipt_file.resolve() == receipt_file and
         sha(receipt_bytes) == context['selectedServedLeafReceiptSha256'] and
         record['generation'] == generation and record['bundleSha256'] == context['bundleSha256'] and
         record['member'] == manifest['name'] and record['caddyCid'] == caddy['Id'] and
         record['hostname'] == 'groupware.datamancy.net' and record['product'] == 'sogo' and
         'APP' in record['routePolicies'] and
         record['servedLeafDerSha256'] == tls['leafSha256'] == context['sourceLeafSha256'] and
         record['caSha256'] == context['caSha256'] == sha(source(tls['caFile'], 65536)) and
         record['privateNetwork'] == 'ingress-control',
         'Selected SOGo current-CID leaf/CA did not read back')
    return {'sourceGenerationId': generation, 'sourceDeployment': manifest['name'],
            'sourceRecipeSha256': sha(source(context['manifest']['path'])),
            'groupwareContainerId': proof['processes']['groupware']['Id'],
            'clientContainerId': client['Id'], 'clientPid': os.getpid(),
            'caddyIp': tls['address'], 'originalLeafSha256': tls['leafSha256'],
            'originalServedLeafReceiptSha256': sha(receipt_bytes)}


def http_request(request):
    need(request['host'] == 'groupware.datamancy.net' and
         request['method'] in ('GET', 'PUT', 'PROPFIND') and
         request['path'].startswith('/SOGo/') and len(request['path']) <= 400 and
         request['port'] == 443 and HEX.fullmatch(request['leafSha256']))
    tls = ssl.create_default_context(cadata=request['caPem'])
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = http.client.HTTPSConnection(request['host'], 443, timeout=20, context=tls)
    connection._create_connection = lambda _a, timeout, *_args, **_kw: socket.create_connection((request['address'], 443), timeout)
    try:
        connection.connect()
        need(sha(connection.sock.getpeercert(binary_form=True)) == request['leafSha256'],
             'Original SOGo Host/SNI leaf changed')
        headers = {'Authorization': 'Basic ' + base64.b64encode(
            (request['username'] + ':' + request['password']).encode()).decode(),
            'Origin': ORIGIN, 'User-Agent': 'p0v3-original-sogo-dav'} if request['username'] else {'Origin': ORIGIN}
        headers.update(request.get('headers', {}))
        body = base64.b64decode(request['body']) if request.get('body') else None
        connection.request(request['method'], request['path'], body=body, headers=headers)
        reply = connection.getresponse()
        payload = reply.read(1048577)
        need(len(payload) <= 1048576)
        return {'status': reply.status, 'headers': {k.lower(): v for k, v in reply.getheaders()},
                'body': base64.b64encode(payload).decode()}
    finally:
        connection.close()


def child_http():
    print(json.dumps(http_request(json.loads(sys.stdin.buffer.read(1048577))), separators=(',', ':')))


def request_client(identity, context, method, path, username=None, password=None, body=None, headers=None):
    tls = context['hostTls']
    need(username in (None, 'alice', 'bob', 'outsider') and
         method in ('GET', 'PUT', 'PROPFIND'))
    payload = {'host': 'groupware.datamancy.net', 'address': identity['caddyIp'], 'port': 443,
               'leafSha256': tls['leafSha256'], 'caPem': source(tls['caFile']).decode(),
               'method': method, 'path': path, 'username': username, 'password': password,
               'body': base64.b64encode(body).decode() if body is not None else None,
               'headers': headers or {}}
    # Already inside the post-start verified QClient netns. Do not attempt host
    # sudo/nsenter or send credentials through an unmounted host executable.
    reply = http_request(payload)
    return reply['status'], reply['headers'], base64.b64decode(reply['body'])


def stopped_source(context, original):
    raw = source(context['sourceStoppedNativeReceiptFile'], 65536)
    receipt = json.loads(raw)
    need(sha(raw) == context['sourceStoppedNativeReceiptSha256'] and
         receipt['sourceGenerationId'] == original['sourceGenerationId'] and
         receipt['sourceDeployment'] == original['sourceDeployment'] and
         receipt['groupwareContainerId'] == original['groupwareContainerId'] and
         receipt['sourceRecipeSha256'] == original['sourceRecipeSha256'] and
         receipt['sourceStoppedProofSha256'] == context['sourceStoppedProofSha256'] and
         receipt['state'] == 'STOPPED' and receipt['pid'] == 0,
         'Owner-held original SOGo CID not independently stopped before target use')
    return receipt


def event_and_contact(nonce, day):
    need(re.fullmatch(r'[0-9a-f]{12}', nonce) and re.fullmatch(r'[0-9]{8}', day))
    event = '/SOGo/dav/alice/Calendar/personal/' + nonce + '.ics'
    contact = '/SOGo/dav/alice/Contacts/personal/' + nonce + '.vcf'
    ics = ('BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//P0V3//Original SOGo//EN\r\n'
           'BEGIN:VEVENT\r\nUID:original-' + nonce + '@groupware.datamancy.net\r\n'
           'DTSTAMP:' + day + 'T090000Z\r\nDTSTART:' + day + 'T100000Z\r\n'
           'DTEND:' + day + 'T110000Z\r\nSUMMARY:Original event ' + nonce + '\r\n'
           'DESCRIPTION:Original private event\r\nCLASS:PRIVATE\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n').encode()
    vcard = ('BEGIN:VCARD\r\nVERSION:3.0\r\nUID:original-' + nonce + '\r\n'
             'FN:Original contact ' + nonce + '\r\nEMAIL:original-' + nonce + '@localhost.invalid\r\n'
             'NOTE:Original private contact\r\nEND:VCARD\r\n').encode()
    return {'event': (event, ics), 'contact': (contact, vcard)}


if __name__ == "__main__":
    raise SystemExit("Browser-dependent qualification adapter retired; no phase executed")

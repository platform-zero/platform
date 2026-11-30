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

SOGO_BROWSER_HELPER_SHA256 = 'be53be8bcc634f3b79b5df4c9e837598167c93a0a363e4460c69e707f08ff9f0'
SOGO_BROWSER_HELPER = Path(__file__).with_name('sogo_qualified.py')
if SOGO_BROWSER_HELPER.is_symlink() or hashlib.sha256(SOGO_BROWSER_HELPER.read_bytes()).hexdigest() != SOGO_BROWSER_HELPER_SHA256:
    raise SystemExit('Original SOGo browser probe source changed')
import sogo_qualified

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


def execute(invocation):
    need(invocation['schemaVersion'] == 1)
    case, context = invocation['invocation'], invocation['context']
    phase = case['binding']['phase']
    need(case['serviceId'] == 'sogo' and case['surface'] == 'HEADLESS' and
         case['variant'] == 'NATIVE' and case['journey'] == 'workflow' and
         phase in ('INSTALL', 'RESTORE') and set(case['requiredAssertions']) ==
         NATIVE | (RESTORE if phase == 'RESTORE' else set()))
    out = Path(invocation['artifactDirectory'])
    need(out.is_absolute() and out.resolve() == out and out.is_dir() and
         stat.S_IMODE(out.stat().st_mode) == 0o700 and out.stat().st_uid == os.getuid())
    context = dict(context, phase=phase, artifactDirectory=str(out), invocationId=case['invocationId'])
    original = invocation['sourceOracle']
    need((original is not None) == (phase == 'RESTORE'))
    if phase == 'RESTORE':
        need(original == json.loads(source(context['originalSogoOracleFile'])) and
             original['sourceGenerationId'] != case['binding']['generationId'])
    creds = json.loads(source(context['sogoUsersFile']))
    need(set(creds) == {'alice', 'bob', 'outsider'} and all(re.fullmatch(r'[0-9a-f]{64}', v) for v in creds.values()) and
         len(set(creds.values())) == 3)
    identity = observed_client(dict(context, phase=phase), case['binding']['generationId'])
    # observed_client verifies the owner-held post-start QClient gate/actor/netns.
    if phase == 'RESTORE':
        iso = json.loads(source(context['sourceIsolationReceiptFile']))
        need(iso['sourceGenerationId'] == original['sourceGenerationId'] and
             iso['targetGenerationId'] == case['binding']['generationId'] and
             iso['sourceDeployment'] == original['sourceDeployment'] and
             iso['groupwareContainerId'] == original['groupwareContainerId'] and
             iso['sourceRecipeSha256'] == original['sourceRecipeSha256'],
             'Original SOGo source/target isolation changed')
        original_spec_bytes = source(context['originalSourceManifestFile'])
        original_spec = json.loads(original_spec_bytes)
        original_binding = original_spec['fragmentBinding']
        need(sha(original_spec_bytes) == original['sourceRecipeSha256'] and
             original_spec['name'] == original['sourceDeployment'] ==
                original['sourceGenerationId'] + '-v2' and
             original_spec['store'] == 'CANONICAL_V2' and
             original_spec['volumes'] == json.loads(source(context['manifest']['path']))['volumes'] and
             original_binding['recipe'] == 'canonical-shared-core-v3' and
             original_binding['phase'] == 'INSTALL' and
             original_binding['resources']['fragments/v3/canonical/r9/index.yaml'] ==
                context['selectedR9Graph']['indexSha256'] and
             original_binding['resources']['fragments/v3/canonical/r9/manifest.yaml'] ==
                context['selectedR9Graph']['manifestSha256'],
             'Original SOGo graph/import lineage changed')
        source_receipt = source(context['originalServedLeafReceiptFile'], 8192)
        prior_leaf = json.loads(source_receipt)
        need(sha(source_receipt) == original['originalServedLeafReceiptSha256'] and
             prior_leaf['generation'] == original['sourceGenerationId'] and
             prior_leaf['bundleSha256'] == context['sourceBundleSha256'] and
             prior_leaf['hostname'] == 'groupware.datamancy.net' and
             prior_leaf['servedLeafDerSha256'] == original['originalLeafSha256'] and
             prior_leaf['member'] == original['sourceDeployment'] and
             prior_leaf['product'] == 'sogo',
             'Original source SOGo issuer leaf replaced during isolated restore')
        stopped_source(context, original)
        nonce, day = original['nonce'], original['day']
    else:
        need(re.fullmatch(r'case-[0-9a-f-]{36}', case['invocationId']))
        nonce = sha(case['invocationId'].encode())[:12]
        day = time.strftime('%Y%m%d', time.gmtime())
    call = lambda method, path, who=None, body=None, headers=None: request_client(
        identity, context, method, path, who, creds.get(who), body, headers)
    objects = event_and_contact(nonce, day)
    need(call('PROPFIND', '/SOGo/dav/alice/Calendar/', headers={'Depth': '0'})[0] == 401 and
         call('PROPFIND', '/SOGo/dav/alice/Calendar/', 'alice', headers={'Depth': '0'},
              body=None)[0] in (200, 207))
    for kind, (path, payload) in objects.items():
        if phase == 'INSTALL':
            need(call('GET', path, 'alice')[0] == 404)
            durable(out / (kind + '.put.intent.json'), {'phase': phase, 'path': path,
                'bodySha256': sha(payload), 'sourceGenerationId': identity['sourceGenerationId']})
            status, _, _ = call('PUT', path, 'alice', body=payload,
                               headers={'Content-Type': 'text/calendar' if kind == 'event' else 'text/vcard',
                                        'If-None-Match': '*'})
            need(status == 201, 'Unknown DAV PUT; do not retry the original effect')
        status, fields, body = call('GET', path, 'alice')
        need(status == 200 and nonce.encode() in body and kind in ('event', 'contact') and
             fields.get('etag') and sha(body) == (sha(body) if phase == 'INSTALL' else original[kind + 'Sha256']))
        if phase == 'INSTALL':
            identity[kind + 'Sha256'] = sha(body)
            identity[kind + 'Etag'] = fields['etag']
        else:
            need(fields['etag'] == original[kind + 'Etag'], 'Original DAV object version changed')
        for outsider in ('bob', 'outsider'):
            denied, _, denied_body = call('GET', path, outsider)
            need(denied in (403, 404) and nonce.encode() not in denied_body,
                 'Foreign user read original private groupware data')
    # Execute the pinned REAL browser child inside this native case AFTER DAV PUT.
    # No caller-authored JSON Boolean can certify draft, keyboard or attachment.
    proof_path = Path(context['originalSogoBrowserProofFile'])
    need(proof_path.is_absolute() and proof_path.resolve() == proof_path and proof_path.parent != out)
    prior = json.loads(source(proof_path)) if phase == 'RESTORE' else None
    if prior is not None:
        sogo_qualified.check_saved_draft(prior)
        need(prior['phase'] == 'INSTALL' and prior['keyboardCompose'] is True and prior['nonce'] == nonce and
             prior['draftIdSha256'] == original['browserDraftIdSha256'] and
             prior['originalAttachmentSha256'] == original['originalAttachmentSha256'])
    browser, browser_artifacts = sogo_qualified.observe(context, identity, phase, out, nonce, day,
        original_draft=prior['draftId'] if prior else None)
    need(browser['nonce'] == nonce and browser['phase'] == phase and
         browser['originalAttachmentSha256'] == context['originalMailAttachmentSha256'] and
         HEX.fullmatch(browser['draftIdSha256']), 'Actual original SOGo browser proof incomplete')
    if phase == 'INSTALL':
        durable(proof_path, browser)
    else:
        target_proof = out / 'sogo-target-browser-proof.json'
        browser_artifacts[target_proof.name] = durable(target_proof, browser)
    if phase == 'INSTALL':
        oracle = dict(identity, nonce=nonce, day=day, browserDraftIdSha256=browser['draftIdSha256'],
                      originalAttachmentSha256=browser['originalAttachmentSha256'])
        path = Path(context['originalSogoOracleFile'])
        need(path.is_absolute() and path.resolve() == path and path.parent != out)
        durable(path, oracle)
    else:
        need(browser['draftIdSha256'] == original['browserDraftIdSha256'] and
             browser['originalAttachmentSha256'] == original['originalAttachmentSha256'],
             'Restored browser did not read the SAME original draft/attachment')
        oracle = original
    artifact = out / 'sogo-original-dav.json'
    return {'schemaVersion': 1, 'invocationId': case['invocationId'],
            'assertions': {key: True for key in sorted(NATIVE | (RESTORE if phase == 'RESTORE' else set()))},
            'artifacts': browser_artifacts | {artifact.name: durable(artifact, {'event': oracle['eventSha256'],
                'contact': oracle['contactSha256'], 'draft': oracle['browserDraftIdSha256']})},
            'oracle': oracle}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    parser.add_argument('--child-http', action='store_true')
    args = parser.parse_args()
    if args.child_http:
        child_http(); return
    result = execute(json.loads(source(args.request)))
    durable(args.result, result)


if __name__ == '__main__':
    main()

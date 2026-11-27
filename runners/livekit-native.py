#!/usr/bin/python3
"""Canonical MatrixRTC media/relay with C1-prepared original room custody.

Only the retained owner ensures the room before this adapter starts; neither HOST_NATIVE
nor WEB QClient can administer the SFU. Participant JWTs come from MatrixRTC for both
original MAS principals, never from a local admin signer.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import base64
import hashlib
import hmac
import http.client
import importlib.util
import ipaddress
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

MATRIX_HELPER_SHA = '4f30d48e674d89c5323c283d63e389970d0feca03a1c3a661299bda06bbfead0'
PROBE_SHA = 'dbe7e41d01f0034447265bc562d5959478061189b5f3c8948f7fff2584294421'
SDK_SHA = '71ede404c69bf43c94bf158d979a796a2b546fc8c18256634e75a741b486435f'
WORKER_SHA = '6c1aa2363ceb3a7720700c47ebc8d6716ed6ea696306e7a7e0ea24e35b4902fa'
NATIVE = {'authorization-denial', 'encrypted-media', 'matrixrtc-call', 'turn-relay', 'wrong-key-denial'}
BROWSER = {'browser-workflow', 'browser-authorization-denial'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}


def matrix_helper():
    helper = Path(__file__).with_name('matrix_qualified.py')
    if hashlib.sha256(helper.read_bytes()).hexdigest() != MATRIX_HELPER_SHA:
        raise ValueError('Original Matrix isolation helper changed')
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location('matrix_qualified', helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def need(value, reason='Original MatrixRTC native observation incomplete'):
    if not value:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compact(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def full9_sha(candidate):
    """Match the sealed acceptance CandidateIdentity serialization, not controller SHA."""
    digests = ('implementationSha256', 'artifactsSha256', 'configurationSha256',
               'acceptanceSha256', 'sitePolicySha256')
    order = digests + ('qualificationScope', 'temporaryCredentialPolicy',
                       'independentOffsiteCustodyVerified', 'offsiteCustodyStatus')
    need(type(candidate) is dict and set(candidate) == set(order) and
         all(type(candidate[k]) is str and re.fullmatch(r'[a-f0-9]{64}', candidate[k])
             for k in digests) and
         candidate['qualificationScope'] == 'LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE' and
         candidate['temporaryCredentialPolicy'] == 'AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED' and
         candidate['independentOffsiteCustodyVerified'] is False and
         candidate['offsiteCustodyStatus'] == 'DEFERRED_UNVERIFIED',
         'Nine-field original release candidate changed')
    return sha(json.dumps({k: candidate[k] for k in order}, separators=(',', ':'),
                          ensure_ascii=False).encode())


def original_room_proof(context, directory, call, source, manifest_sha, livekit_cid, private_file):
    """Verify only a C1 owner-proof, not a caller-nominated SFU/admin endpoint."""
    target = directory / 'owner-proofs/livekit-room.result.json'
    proof_file = Path(context['originalRtcRoomProofFile'])
    need(proof_file == target and target.is_absolute() and target.resolve() == target and
         re.fullmatch(r'[a-f0-9]{64}', context['originalRtcRoomProofSha256']))
    raw = private_file(proof_file, 8192).read_bytes()
    need(sha(raw) == context['originalRtcRoomProofSha256'],
         'Original owner room proof changed after CASE_PREPARE')
    proof = json.loads(raw)
    fields = {'schemaVersion', 'invocationId', 'phase', 'sourceGenerationId',
              'targetGenerationId', 'sourceBundleSha256', 'releaseCandidateSha256',
              'selectedManifestSha256', 'roomId', 'selectedLivekitContainerId',
              'ownerOriginalReceiptSha256', 'readerOriginalReceiptSha256',
              'ownerIntentSha256', 'invalidTokenDenied', 'nativeRoomReadback',
              'ownerEffectFenced', 'roomCreated'}
    local = private_file(directory / 'owner-proofs/livekit-room-prepare.intent.json', 4096).read_bytes()
    native_raw = private_file(directory / 'owner-proofs/livekit-room.intent.json', 8192).read_bytes()
    local_intent, native_intent = json.loads(local), json.loads(native_raw)
    phase, generation = call['binding']['phase'], call['binding']['generationId']
    source_sha = (context['sourceBundleSha256'] if phase == 'RESTORE'
                  else context['bundleSha256'])
    need(type(local_intent) is dict and local_intent == {
        'schemaVersion': 1, 'action': 'PREPARE_ORIGINAL_ROOM',
        'invocationId': call['invocationId'], 'phase': phase,
        'sourceGenerationId': source['sourceGenerationId'], 'targetGenerationId': generation,
        'roomId': source['roomId'], 'selectedManifestSha256': manifest_sha})
    native_fields = {'schemaVersion', 'invocationId', 'phase', 'sourceGenerationId',
                     'targetGenerationId', 'sourceBundleSha256', 'releaseCandidateSha256',
                     'selectedManifestSha256', 'roomId', 'selectedLivekitContainerId',
                     'localPrepareIntentSha256', 'ownerOriginalReceiptSha256',
                     'readerOriginalReceiptSha256'}
    need(type(native_intent) is dict and set(native_intent) == native_fields and
         type(native_intent['schemaVersion']) is int and native_intent['schemaVersion'] == 1 and
         native_intent['localPrepareIntentSha256'] == sha(local))
    need(type(proof) is dict and set(proof) == fields and type(proof['schemaVersion']) is int and
         proof['schemaVersion'] == 1 and proof['invocationId'] == call['invocationId'] and
         proof['phase'] == phase and proof['sourceGenerationId'] == source['sourceGenerationId'] and
         proof['targetGenerationId'] == generation and proof['sourceBundleSha256'] == source_sha and
         proof['releaseCandidateSha256'] == full9_sha(call['binding']['candidate']) and
         proof['selectedManifestSha256'] == manifest_sha and
         proof['roomId'] == source['roomId'] and proof['selectedLivekitContainerId'] == livekit_cid and
         proof['ownerIntentSha256'] == sha(native_raw) and
         all(native_intent[k] == proof[k] for k in native_fields - {'localPrepareIntentSha256'}) and
         all(re.fullmatch(r'[a-f0-9]{64}', proof[k]) for k in
             ('ownerOriginalReceiptSha256', 'readerOriginalReceiptSha256')) and
         proof['ownerOriginalReceiptSha256'] != proof['readerOriginalReceiptSha256'] and
         proof['invalidTokenDenied'] is True and proof['nativeRoomReadback'] is True and
         proof['ownerEffectFenced'] is True and type(proof['roomCreated']) is bool,
         'No complete C1-fenced original RoomService readback')
    return proof


def invalid_participant(token):
    """Corrupt a real participant signature; do not sign an administrator JWT."""
    parts = token.split('.')
    need(len(parts) == 3 and len(parts[2]) >= 8)
    return parts[0] + '.' + parts[1] + '.' + ('A' if parts[2][0] != 'A' else 'B') + parts[2][1:]


def child_http():
    """Fixed nsenter child: stdin-only bearer, exact native origin, bounded response."""
    input_data = json.loads(sys.stdin.buffer.read(32768 + 1))
    need(input_data['host'] in ('matrix-rtc.datamancy.net', 'matrix.datamancy.net') and
         input_data['method'] == 'GET' and input_data['port'] == 443 and
         input_data['path'].startswith(('/livekit/jwt/', '/_matrix/client/')) and
         re.fullmatch(r'[a-f0-9]{64}', input_data['leafSha256']))
    tls = ssl.create_default_context(cadata=input_data['caPem'])
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(input_data['host'], 443, context=tls, timeout=15)
    conn._create_connection = lambda _address, timeout, *_args, **_kw: socket.create_connection(
        (input_data['address'], 443), timeout)
    try:
        conn.connect()
        need(sha(conn.sock.getpeercert(binary_form=True)) == input_data['leafSha256'],
             'Original SNI/host TLS leaf changed')
        need(input_data.get('body') is None)
        conn.request('GET', input_data['path'],
                     headers={'Authorization': 'Bearer ' + input_data['bearer'],
                              'Content-Type': 'application/json'})
        response = conn.getresponse()
        body = response.read(1024 * 1024 + 1)
        need(len(body) <= 1024 * 1024)
        print(json.dumps({'status': response.status, 'body': json.loads(body) if body else {}}, separators=(',', ':')))
    finally:
        conn.close()


def isolated_call(namespace_pid, data, mode):
    need(type(namespace_pid) is int and namespace_pid > 1 and
         mode in ('HOST_NATIVE', 'QCLIENT_RUNNER'))
    child = ['/usr/bin/python3', str(Path(__file__).resolve()), '--child-http']
    # The WEB QClient already inhabits its single owner-audited target namespace.
    # It cannot borrow host sudo/nsenter or a source namespace after restore.
    args = child if mode == 'QCLIENT_RUNNER' else [
        '/usr/bin/sudo', '-n', '/usr/bin/nsenter', '--target=' + str(namespace_pid), '--net',
        '--setuid=' + str(os.getuid()), '--setgid=' + str(os.getgid()), *child]
    result = subprocess.run(args, input=compact(data), capture_output=True, timeout=30,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'})
    need(result.returncode == 0 and len(result.stdout) < 1024 * 1024,
         'Native RTC request uncertain; never replay an effect')
    return json.loads(result.stdout)


def signed_participant(token, key, secret, subject, room):
    parts = token.split('.')
    need(len(parts) == 3 and len(token) < 8192)
    def decode(part):
        return json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
    header, claims = decode(parts[0]), decode(parts[1])
    need(header.get('alg') == 'HS256' and claims['iss'] == key and claims['sub'] == subject and
         claims['nbf'] <= int(time.time()) < claims['exp'] <= int(time.time()) + 300 and
         claims['video']['room'] == room and claims['video']['roomJoin'] is True and
         claims['video'].get('roomAdmin') is not True and claims['video'].get('roomCreate') is not True and
         hmac.compare_digest(parts[2], base64.urlsafe_b64encode(hmac.digest(
             secret.encode(), (parts[0] + '.' + parts[1]).encode(), 'sha256')).rstrip(b'=').decode()),
         'MatrixRTC authorizer issued an unbound or invalid original user grant')
    return claims


def execute(request, forced_variant=None):
    need(request.get('schemaVersion') == 1)
    call, context = request['invocation'], request['context']
    key = (call['serviceId'], call['surface'], call['variant'])
    need(call['serviceId'] == 'livekit' and call['journey'] == 'workflow' and
         key in {('livekit', 'HEADLESS', 'NATIVE'), ('livekit', 'WEB', 'BROWSER')} and
         (forced_variant is None or forced_variant == call['variant']))
    phase, generation = call['binding']['phase'], call['binding']['generationId']
    mode = 'QCLIENT_RUNNER' if call['surface'] == 'WEB' else 'HOST_NATIVE'
    need(phase in ('INSTALL', 'RESTORE') and re.fullmatch(r'q-[a-f0-9]{12}', generation) and
         re.fullmatch(r'case-[a-f0-9-]{36}', call['invocationId']) and
         request.get('url') == (None if mode == 'HOST_NATIVE' else 'https://matrix-rtc.datamancy.net/') and
         context['canonicalRecipe'] == 'canonical-shared-core-v3' and
         context['executionMode'] == mode)
    expected = (NATIVE if call['variant'] == 'NATIVE' else BROWSER) | (RESTORE if phase == 'RESTORE' else set())
    need(set(call['requiredAssertions']) == expected)
    original = request['sourceOracle']
    need((original is not None) == (phase == 'RESTORE'))
    m = matrix_helper()
    directory = Path(request['artifactDirectory'])
    need(directory.is_absolute() and directory.resolve() == directory and directory.is_dir() and
         stat.S_IMODE(directory.stat().st_mode) == 0o700 and directory.stat().st_uid == os.getuid())
    manifest_file = m.private_file(context['manifest']['path'])
    need(m.digest(manifest_file) == context['manifest']['sha256'])
    manifest = json.loads(manifest_file.read_text())
    if phase == 'RESTORE':
        original_manifest = m.private_file(context['originalSourceManifestFile'])
        need(m.digest(original_manifest) == original['sourceRecipeSha256'] and
             m.selected_r9(json.loads(original_manifest.read_text()),
                           original['sourceGenerationId'], context, 'INSTALL') ==
             original['sourceDeployment'] and
             original['sourceDeployment'] != manifest['name'] and
             original['sourceContainers'] and
             all(m.private_file(Path(context['originalSourceInputsDirectory']) / file).read_bytes() ==
                 m.private_file(Path(context['inputsDirectory']) / file).read_bytes()
                 for file in ('synapse-homeserver.yaml', 'mas.yaml', 'livekit.yaml',
                              'rtc-registration.yaml', 'mas-signing.pem')),
             'Original MatrixRTC signed manifest or signing inputs changed after capture')
    if mode == 'QCLIENT_RUNNER':
        items, client, address = m.qclient_topology(
            manifest, generation, original, context, phase, directory, call['invocationId'])
    else:
        items, client, address = m.canonical_topology(
            manifest, generation, original, None, context, phase)
    pins, _ = m.canonical_pins(context, client['State']['Pid'], address)
    if mode == 'QCLIENT_RUNNER':
        need(Path(context['originalMatrixOracleFile']) ==
             directory / 'owner-proofs/livekit-original-oracle.json' and
             Path(context['originalClientMediaKeyFile']) ==
             directory / 'owner-proofs/livekit-original-media-key.hex',
             'QClient original room and media key must be the C1 case-local copies')
    source = json.loads(m.private_file(context['originalMatrixOracleFile']).read_text())
    need(source['sourceGenerationId'] == (generation if phase == 'INSTALL' else original['sourceGenerationId']) and
         source['sourceStore'] == 'CANONICAL_V2' and
         source['sourceDeployment'] == source['sourceGenerationId'] + '-v2' and
         source['sourceRecipeSha256'] == (context['manifest']['sha256'] if phase == 'INSTALL' else
                                          original['sourceRecipeSha256']) and
         re.fullmatch(r'![A-Za-z0-9_-]{8,80}:matrix\.datamancy\.net', source['roomId']) and
         source['matrixOwnerId'] == '@owner:matrix.datamancy.net' and
         source['matrixReaderId'] == '@reader:matrix.datamancy.net')
    if phase == 'RESTORE':
        need(source == original['feature'] and
             source['sourceContainers'] == original['sourceContainers'] and
             source['sourceGenerationId'] != generation,
             'Original encrypted room or authorized subjects replaced')
        m.restore_ledger(Path(context['inputsDirectory']), items)
    media_key = m.private_file(context['originalClientMediaKeyFile']).read_text().strip()
    need(re.fullmatch(r'[a-f0-9]{64}', media_key) and
         sha(media_key.encode()) == source['mediaKeySha256'],
         'Client-owned original E2EE media key missing')
    sealed = m.private_file(Path(context['inputsDirectory']) / 'livekit.yaml').read_text()
    matched = re.search(r'^  "([a-f0-9]{64})": "([a-f0-9]{64})"$', sealed, re.M)
    need(matched is not None)
    api_key, api_secret = matched.groups()
    room = source['roomId']
    sfu_network = 'p0v3-live-' + manifest['name'] + '-rtc-data'
    sfu = items['livekit']['NetworkSettings']['Networks'][sfu_network]['IPAddress']
    need(ipaddress.ip_address(sfu).is_private and sfu != address)
    original_room_proof(context, directory, call, source, context['manifest']['sha256'],
                        items['livekit']['Id'], m.private_file)
    def remote(host, path, token):
        config = context['hostTls'][host]
        return isolated_call(client['State']['Pid'], {'host': host, 'address': address, 'port': 443,
            'method': 'GET', 'path': path, 'bearer': token,
            'caPem': m.private_file(config['caFile']).read_text(), 'leafSha256': config['leafSha256']}, mode)
    need(all(field in context for field in ('ownerMatrixBearerFile', 'readerMatrixBearerFile')))
    tokens = {}
    for who, subject in (('owner', source['matrixOwnerId']), ('reader', source['matrixReaderId'])):
        token_file = Path(context[who + 'MatrixBearerFile'])
        need(token_file == directory / ('owner-proofs/livekit-original-' + who + '.token'),
             'Original principal must come from this C1 case, not an old source host')
        bearer = m.private_file(token_file, 8192).read_text().strip()
        need(len(bearer) in range(40, 8193))
        identity = remote('matrix.datamancy.net', '/_matrix/client/v3/account/whoami', bearer)
        need(identity['status'] == 200 and identity['body']['user_id'] == subject)
        authorization = remote('matrix-rtc.datamancy.net', '/livekit/jwt/sfu/get?room=' + quote(room, safe=''), bearer)
        need(authorization['status'] == 200 and authorization['body']['url'] == 'wss://matrix-rtc.datamancy.net/livekit/sfu/' and
             re.fullmatch(r'[A-Za-z0-9._~+/=-]{64,8192}', authorization['body']['jwt']))
        signed_participant(authorization['body']['jwt'], api_key, api_secret, subject, room)
        tokens[who] = authorization['body']['jwt']
    need(remote('matrix-rtc.datamancy.net', '/livekit/jwt/sfu/get?room=' + quote(room, safe=''),
                'invalid-original-user')['status'] in (401, 403))
    invalid = invalid_participant(tokens['owner'])
    sdk = m.tool(context['tools']['sdk'])
    worker = m.tool(context['tools']['worker'])
    java, chromium, probe = (m.tool(context['tools'][k]) for k in ('java', 'chromium', 'probe'))
    need(context['tools']['sdk']['sha256'] == SDK_SHA and
         context['tools']['worker']['sha256'] == WORKER_SHA and
         context['tools']['probe']['sha256'] == PROBE_SHA)
    jars = [m.tool(entry) for entry in context['tools']['jars']]
    need(len(jars) == 4 and len(set(jars)) == 4)
    need(sfu and sfu != address)
    turn_cert = m.private_file(Path(context['inputsDirectory']) / 'rtc-turn.pem')
    public = subprocess.run(['/usr/bin/openssl', 'x509', '-in', str(turn_cert), '-pubkey', '-noout'],
                            capture_output=True, timeout=15, check=True).stdout
    der = subprocess.run(['/usr/bin/openssl', 'pkey', '-pubin', '-outform', 'DER'],
                         input=public, capture_output=True, timeout=15, check=True).stdout
    turn_pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
    payload = {'origin': 'https://matrix-rtc.datamancy.net', 'sdk': sdk, 'worker': worker, 'chromium': chromium,
        'senderToken': tokens['owner'], 'receiverToken': tokens['reader'], 'invalidToken': invalid,
        'mediaKey': media_key, 'wrongMediaKey': ('a' if media_key[0] != 'a' else 'b') + media_key[1:],
        'spki': pins + ',' + turn_pin, 'address': address, 'sfuAddress': sfu,
        'directory': str(directory)}
    browser = [java, '-Djava.io.tmpdir=' + str(directory), '--class-path', ':'.join(jars), probe]
    child = browser if mode == 'QCLIENT_RUNNER' else [
        '/usr/bin/sudo', '-n', '/usr/bin/nsenter', '--target=' + str(client['State']['Pid']),
        '--net', '--setuid=' + str(os.getuid()), '--setgid=' + str(os.getgid()), *browser]
    result = subprocess.run(child, input=json.dumps(payload), capture_output=True, text=True, timeout=300,
                            env={'PATH': '/usr/bin:/bin', 'HOME': str(directory),
                                 'TMPDIR': str(directory), 'PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD': '1'})
    need(result.returncode == 0 and len(result.stdout) < 1048576,
         'Original MatrixRTC live media uncertain; retain the room intent')
    observed = json.loads(result.stdout)
    need(observed['passed'] is True and observed['fullStackAcceptance'] is False and
         all(observed[k] is True for k in ('clientMediaE2eeVerified', 'wrongMediaKeyDenied',
             'syntheticVideoDecoded', 'syntheticAudioReceived', 'reliableDataDelivered',
             'invalidTokenDenied', 'forcedTurnRelayObserved', 'dtlsConnected')) and
         observed['receiverStats']['decodedAudio']['rms'] > 0 and
         observed['receiverStats']['peers'], 'Actual relay E2EE media not observed')
    # Reinspect source and client after browser effects; no callback Boolean is retirement proof.
    if mode == 'QCLIENT_RUNNER':
        again, same_client, same_address = m.qclient_topology(
            manifest, generation, original, context, phase, directory, call['invocationId'])
    else:
        again, same_client, same_address = m.canonical_topology(
            manifest, generation, original, None, context, phase)
    need(same_client['Id'] == client['Id'] and same_address == address and
         {k: v['Id'] for k, v in again.items()} == {k: v['Id'] for k, v in items.items()} and
         m.digest(manifest_file) == context['manifest']['sha256'] and
         (phase != 'RESTORE' or
          m.digest(m.private_file(context['originalSourceManifestFile'])) == original['sourceRecipeSha256']))
    feature = {'sourceGenerationId': source['sourceGenerationId'], 'matrixOwnerId': source['matrixOwnerId'],
               'matrixReaderId': source['matrixReaderId'], 'roomId': room,
               'mediaKeySha256': source['mediaKeySha256']}
    if phase == 'RESTORE':
        need(original['feature'] == source, 'Original RTC identities/key custody changed')
        oracle = original
    else:
        oracle = {'feature': source, 'sourceGenerationId': generation,
                  'sourceDeployment': manifest['name'], 'sourceRecipeSha256': context['manifest']['sha256'],
                  'sourceContainers': {k: v['Id'] for k, v in items.items()}}
    proof = {'serviceId': 'livekit', 'variant': call['variant'], 'phase': phase,
             'source': feature, 'selectedRelay': observed['receiverStats']['peers'],
             'received': observed['receiverStats']['received'],
             'mediaE2ee': observed['clientMediaE2eeVerified'],
             'wrongKeyDenied': observed['wrongMediaKeyDenied']}
    artifact = directory / ('livekit-' + call['variant'].lower() + '-original.json')
    m.save(artifact, proof)
    artifacts = {artifact.name: m.digest(artifact)}
    video = directory / 'received-video.png'
    need(video.is_file() and not video.is_symlink())
    video.chmod(0o600)
    m.private_file(video, 16 * 1024 * 1024)
    artifacts[video.name] = m.digest(video)
    return {'schemaVersion': 1, 'invocationId': call['invocationId'],
            'assertions': {name: True for name in sorted(expected)},
            'artifacts': artifacts, 'oracle': oracle}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request')
    parser.add_argument('--result')
    parser.add_argument('--child-http', action='store_true')
    args = parser.parse_args()
    if args.child_http:
        child_http()
        return
    if not args.request or not args.result:
        raise SystemExit('Exact native request/result required')
    try:
        m = matrix_helper()
        request = json.loads(m.private_file(args.request).read_text())
        m.save(args.result, execute(request, forced_variant='NATIVE'))
    except Exception:
        raise SystemExit('LiveKit original-state native media uncertain; retain source') from None


if __name__ == '__main__':
    main()

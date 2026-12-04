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


if __name__ == "__main__":
    raise SystemExit("Browser-dependent qualification adapter retired; no phase executed")

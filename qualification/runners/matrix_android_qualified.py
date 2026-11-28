#!/usr/bin/python3
"""Official Element X Android API34/API36, bound to ORIGINAL Matrix/MAS/RTC source evidence.

The native transport/isolated bridge and original Oracle are separately held by the controller;
this adapter must independently reobserve the APK signer, UI, original encrypted message,
subject, and selected TURN relay. No synthetic activity, network-wide DNS or TLS bypass.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import socket
import ssl
import struct
import subprocess
import sys
import time
from urllib.parse import quote
import uuid
import xml.etree.ElementTree as ET

APP = 'io.element.android.x'
APK_SHA = 'c974bf384c98926765746b1324cd43f75c54bc3ba542957132c887698eacf9a6'
SIGNER_SHA = '6a2fdc3148049ce0d5c6e85010723b83fb207d20c7477f5c22ac53c877e92d47'
ORIGINS = {'synapse': 'https://matrix.datamancy.net/', 'element': 'https://chat.datamancy.net/',
           'matrix-authentication-service': 'https://matrix-auth.datamancy.net/',
           'livekit': 'https://matrix-rtc.datamancy.net/'}
HOSTS = {'matrix.datamancy.net', 'chat.datamancy.net', 'matrix-auth.datamancy.net',
         'auth.datamancy.net', 'matrix-rtc.datamancy.net'}
ASSERTIONS = {'client-login', 'client-workflow', 'client-authorization-denial'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
HEX = re.compile(r'[a-f0-9]{64}\Z')

# The generic one-use case spool is owned by recovery. It transports only fixed,
# bounded typed actions; it never gives this QClient a host command or Podman socket.
from native_control import NativeCaseControl


def need(value, reason='Official Element X native observation incomplete'):
    if not value:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def private(path, maximum=2 * 1024 * 1024):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
             info.st_uid == os.getuid() and info.st_nlink == 1 and info.st_size <= maximum,
             'Untrusted original input')
        data = os.read(fd, maximum + 1)
        need(len(data) == info.st_size)
        return data
    finally:
        os.close(fd)


def save(path, value):
    path = Path(path)
    data = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    need(path.parent.is_absolute() and path.parent.resolve() == path.parent and
         stat.S_IMODE(path.parent.stat().st_mode) == 0o700 and path.parent.stat().st_uid == os.getuid())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    # Persist the exclusive directory entry before any owner-side action.
    parent = os.open(path.parent, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    return sha(data)


def device(android, *arguments, input_data=None, timeout=40):
    need(Path(android['adb']).is_absolute() and re.fullmatch(r'emulator-\d+', android['serial']))
    result = subprocess.run([android['adb'], '-s', android['serial'], *arguments], input=input_data,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    need(result.returncode == 0 and len(result.stdout) <= 2 * 1024 * 1024 and
         len(result.stderr) <= 32768, 'Uncertain official Android device action')
    return result.stdout


def installed_official(android, evidence, suffix=''):
    """Independently hash and inspect the installed package; do not trust a caller Boolean."""
    need(android['packageName'] == APP)
    located = device(android, 'shell', 'pm', 'path', APP).decode().strip().splitlines()
    need(len(located) == 1 and re.fullmatch(r'package:/data/app/[a-zA-Z0-9_./=-]+/base.apk', located[0]),
         'Official Element X package is missing or split differently')
    apk_path = located[0][len('package:'):]
    native_hash = device(android, 'shell', 'sha256sum', apk_path).decode().strip().split()
    need(len(native_hash) == 2 and native_hash[0] == APK_SHA and native_hash[1] == apk_path,
         'Installed official client differs from the approved APK')
    # The exact installed base APK, not a separately named downloaded file, is inspected.
    need(suffix in ('', '-reader'))
    artifact = evidence / ('element-x-installed' + suffix + '.apk')
    need(not artifact.exists() and not artifact.is_symlink())
    try:
        process = subprocess.run([android['adb'], '-s', android['serial'], 'pull', apk_path, str(artifact)],
                                 capture_output=True, timeout=120,
                                 env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        need(process.returncode == 0 and artifact.is_file() and not artifact.is_symlink() and
             artifact.stat().st_size < 256 * 1024 * 1024, 'Cannot independently inspect installed APK')
        artifact.chmod(0o600)
        with artifact.open('rb') as stream:
            need(hashlib.file_digest(stream, 'sha256').hexdigest() == APK_SHA, 'Installed APK pin changed')
        apksigner = Path(android['apksigner'])
        need(apksigner.is_absolute() and apksigner.resolve() == apksigner and
             apksigner.is_file() and HEX.fullmatch(android['apksignerSha256']))
        with apksigner.open('rb') as stream:
            need(hashlib.file_digest(stream, 'sha256').hexdigest() == android['apksignerSha256'],
                 'APK signer verifier tool changed')
        result = subprocess.run([str(apksigner), 'verify', '--print-certs', str(artifact)],
                                capture_output=True, timeout=40)
        need(result.returncode == 0 and len(result.stdout) < 32768, 'Installed APK signature failed')
        match = re.findall(rb'Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})', result.stdout)
        need(len(match) == 1 and match[0].decode().lower() == SIGNER_SHA,
             'Official Element X signer identity changed')
    finally:
        if artifact.is_file() and not artifact.is_symlink():
            artifact.unlink()  # Local, owned temporary APK copy only. No emulator/runtime cleanup.
    return {'apkSha256': APK_SHA, 'signerSha256': SIGNER_SHA, 'package': APP}


def screenshot(android, path):
    """Private native UI evidence; never dump OAuth, password or MFA screens."""
    path = Path(path)
    need(path.is_absolute() and path.parent.resolve() == path.parent and
         stat.S_IMODE(path.parent.stat().st_mode) == 0o700 and
         path.parent.stat().st_uid == os.getuid())
    result = subprocess.run([android['adb'], '-s', android['serial'], 'exec-out', 'screencap', '-p'],
                            capture_output=True, timeout=30,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    need(result.returncode == 0 and result.stdout.startswith(b'\x89PNG\r\n\x1a\n') and
         result.stdout[8:16] == b'\x00\x00\x00\x0dIHDR' and
         1000 <= len(result.stdout) <= 16 * 1024 * 1024 and len(result.stderr) < 1024)
    width, height = struct.unpack('>II', result.stdout[16:24])
    need(320 <= width <= 1600 and 480 <= height <= 3400, 'Foreign Android screenshot bounds')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as evidence:
        evidence.write(result.stdout)
        evidence.flush()
        os.fsync(evidence.fileno())
    return sha(result.stdout)


def ui(android):
    # /dev/stdout avoids leaving the protected original room text on Android shared storage.
    output = device(android, 'shell', 'uiautomator', 'dump', '/dev/stdout').decode('utf-8', 'strict')
    xml = output[output.index('<?xml'):]
    need(len(xml) < 1024 * 1024)
    return list(ET.fromstring(xml).iter('node'))


def label(node):
    return ' '.join(filter(None, [node.attrib.get('text', '').strip(), node.attrib.get('content-desc', '').strip()]))


def texts(android):
    return [label(node) for node in ui(android)]


def shown(android, pattern):
    return any(re.search(pattern, value, re.I) for value in texts(android))


def tap(android, *patterns):
    controls = [node for node in ui(android) if node.attrib.get('clickable') == 'true' and
                any(re.search(r'\A(?:' + pattern + r')\Z', label(node), re.I) for pattern in patterns)]
    # Accessibility nodes are sometimes a clickable labelled parent of a labelled child.
    # Never arbitrarily choose the first match or assume coordinates across API levels.
    need(len(controls) == 1, 'Ambiguous or missing Element X accessibility control')
    bounds = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', controls[0].attrib.get('bounds', ''))
    need(bounds is not None)
    a, b, c, d = map(int, bounds.groups())
    need(0 <= a < c <= 1600 and 0 <= b < d <= 3400)
    device(android, 'shell', 'input', 'tap', str((a + c) // 2), str((b + d) // 2))


def type_public(android, text):
    need(re.fullmatch(r'[a-zA-Z0-9.:/_@!~-]{1,160}', text))
    device(android, 'shell', 'input', 'text', text)


def type_secret(android, text):
    """No credential ever appears in host/device argv, UI dump artifact, or diagnostic text."""
    need(re.fullmatch(r'[a-zA-Z0-9]{6,128}', text))
    command = '''IFS= read -r secret || exit 1
      while [ -n "$secret" ]; do
        first=${secret%${secret#?}}; secret=${secret#?}
        case "$first" in
          [a-zA-Z0-9]) input text "$first" || exit 1;;
          *) exit 1;;
        esac
      done'''
    output = device(android, 'shell', 'sh', '-c', command, input_data=(text + '\n').encode(), timeout=150)
    need(not output, 'Private Android UI input produced unexpected output')


def totp(seed):
    need(re.fullmatch(r'[A-Z2-7]{16,128}', seed))
    key = base64.b32decode(seed + '=' * (-len(seed) % 8), casefold=False)
    counter = int(time.time()) // 30
    digest = hmac.digest(key, struct.pack('>Q', counter), 'sha1')
    offset = digest[-1] & 15
    return f'{(struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7fffffff) % 1000000:06d}'


def login(android, original, custody, phase):
    device(android, 'shell', 'monkey', '-p', APP, '-c', 'android.intent.category.LAUNCHER', '1')
    need(shown(android, r'Element|Sign in|Rooms|Chats'), 'Official Element X foreground absent')
    # Reusing an already logged-in installation is permitted ONLY after native subject and
    # device-revision readback. A restored phone must have a new original-user device session.
    if not shown(android, r'Sign in|Get started|Choose a server'):
        need(shown(android, 'Rooms|Chats'), 'Wrong existing Element X session')
        return
    tap(android, 'Sign in', 'Get started')
    if shown(android, 'Other homeserver|Change server|Edit server'):
        tap(android, 'Other homeserver', 'Change server', 'Edit server')
        type_public(android, 'matrix.datamancy.net')
        tap(android, 'Continue', 'Next')
    need(shown(android, 'Continue with|Sign in with'), 'Native MAS delegation not offered')
    tap(android, 'Continue with.*', 'Sign in with.*')
    need(shown(android, 'Original Keycloak|Username|Email'), 'Original Keycloak authority not shown')
    if shown(android, 'Original Keycloak'):
        tap(android, 'Original Keycloak')
    tap(android, 'Username', 'Email')
    type_public(android, custody['username'])
    tap(android, 'Password')
    type_secret(android, custody['password'])
    tap(android, 'Sign in', 'Log in')
    need(shown(android, 'One-time|Authenticator|Authentication code'), 'Original MFA was bypassed')
    tap(android, 'One-time.*', 'Authenticator.*', 'Authentication code')
    type_secret(android, totp(custody['totpSecret']))
    tap(android, 'Verify', 'Continue', 'Sign in')
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline and not shown(android, 'Rooms|Chats|Use recovery key|Restore.*messages|Verify this device'):
        time.sleep(2)
    if phase == 'RESTORE':
        need(shown(android, 'Use recovery key|Restore.*messages|Verify this device'),
             'Fresh device was not offered original encrypted-key recovery')
        tap(android, 'Use recovery key', 'Restore.*messages', 'Verify this device')
        type_secret(android, custody['recoveryKey'].replace(' ', ''))
        tap(android, 'Continue', 'Restore', 'Verify')
    need(shown(android, 'Rooms|Chats') and not shown(android, 'Create an account'),
         'Original MAS/Keycloak principal did not reach official Element X room UI')


def actual_android_device(android, original):
    """This device's Matrix ID must be visible in the OFFICIAL app, not caller metadata."""
    tap(android, 'Settings', 'Open settings', 'Profile')
    if not shown(android, re.escape(original['matrixUserId'])) and shown(android, 'Account'):
        tap(android, 'Account')
    need(shown(android, re.escape(original['matrixUserId'])),
         'Official Element X is not the original Matrix subject')
    tap(android, 'Devices', 'Sessions', 'Manage devices')
    matching = []
    for node in ui(android):
        value = label(node)
        if re.search(r'This device', value, re.I):
            match = re.search(r'(?:Device ID|This device)[^A-Za-z0-9]*([A-Z0-9]{8,80})', value, re.I)
            if match:
                matching.append(match.group(1))
    need(len(matching) == 1 and re.fullmatch(r'[A-Z0-9]{8,80}', matching[0]),
         'Native Android device identifier not visible in original account UI')
    device(android, 'shell', 'input', 'keyevent', 'KEYCODE_BACK')
    device(android, 'shell', 'input', 'keyevent', 'KEYCODE_BACK')
    return matching[0]


def original_room(android, original, phase):
    need(re.fullmatch(r'@[a-z0-9_-]+:matrix\.datamancy\.net', original['matrixUserId']) and
         re.fullmatch(r'![A-Za-z0-9_-]{8,80}:matrix\.datamancy\.net', original['roomId']) and
         re.fullmatch(r'\$[A-Za-z0-9_-]{8,220}', original['eventId']) and HEX.fullmatch(original['cipherSha256']))
    tap(android, re.escape(original['roomName']))
    need(shown(android, re.escape(original['messageText'])),
         'Original Matrix encrypted event not decrypted by official Element X')
    need(shown(android, 'Encrypted|Encryption|Secure'), 'Original room E2EE UI unavailable')
    if phase == 'RESTORE':
        need(not shown(android, 'Unable to decrypt|Missing encryption keys'),
             'Original encrypted session was not recovered')


def denial(android, original):
    # Check a private original room that the same original principal has never joined.
    # No API-only 403 can stand in for an official client authorization denial.
    need(re.fullmatch(r'![A-Za-z0-9_-]{8,80}:matrix\.datamancy\.net', original['forbiddenRoomId'])
         and original['forbiddenRoomId'] != original['roomId'])
    need(re.fullmatch(r'[A-Za-z0-9_-]{8,60}', original['forbiddenRoomName']))
    tap(android, 'Search', 'Search rooms')
    type_public(android, original['forbiddenRoomName'])
    need(shown(android, 'No results|not found|not invited|Access denied|Forbidden'),
         'Original forbidden Matrix room was accessible to the Android client')


def matrix_get(context, path, token, expected=200, parse_json=True):
    bridge = context['nativeMatrixBridge']
    need(bridge['originalHost'] == 'matrix.datamancy.net' and bridge['port'] == 443 and
         ipaddress.ip_address(bridge['address']).is_private and
         not ipaddress.ip_address(bridge['address']).is_loopback and
         HEX.fullmatch(bridge['leafSha256']))
    ca = private(bridge['caFile']).decode('ascii')
    tls = ssl.create_default_context(cadata=ca)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = http.client.HTTPSConnection('matrix.datamancy.net', 443, context=tls, timeout=15)
    # The original hostname is still the SNI/Host authority, but native packets are pinned
    # to the restricted target bridge; no global DNS, public API or wildcard trust.
    connection._create_connection = lambda _addr, timeout, *_args, **_kw: socket.create_connection(
        (bridge['address'], 443), timeout)
    try:
        connection.connect()
        need(sha(connection.sock.getpeercert(binary_form=True)) == bridge['leafSha256'],
             'Restored original-hostname TLS leaf changed')
        connection.request('GET', path, headers={'Authorization': 'Bearer ' + token})
        reply = connection.getresponse()
        body = reply.read(1024 * 1024 + 1)
        need(len(body) <= 1024 * 1024)
        need(reply.status == expected, 'Original Matrix room native authority changed')
        return json.loads(body) if parse_json else body
    finally:
        connection.close()


def selected_r9_member(context, generation, phase=None):
    """Target generation and selected graph authority for every Android native observer."""
    need(re.fullmatch(r'q-[a-f0-9]{12}', generation))
    manifest = json.loads(private(context['manifest']['path']))
    graph = context['selectedR9Graph']; binding = manifest['fragmentBinding']
    need(sha(private(context['manifest']['path'])) == context['manifest']['sha256'] and
         set(graph) == {'indexSha256', 'manifestSha256'} and
         all(HEX.fullmatch(value) for value in graph.values()) and
         manifest['name'] == generation + '-v2' and manifest['store'] == 'CANONICAL_V2' and
         binding['recipe'] == 'canonical-shared-core-v3' and
         (phase is None or binding['phase'] == phase) and
         binding['resources']['fragments/v3/canonical/r9/index.yaml'] == graph['indexSha256'] and
         binding['resources']['fragments/v3/canonical/r9/manifest.yaml'] == graph['manifestSha256'] and
         {'fragments/v3/livekit/r1/fragment.yaml',
          'fragments/v3/matrix-authentication-service/r3/fragment.yaml'} <= set(binding['resources']),
         'Official Android journey is not bound to selected r9 Matrix graph')
    return manifest['name']


def owner_readback(control, context, action, **fields):
    """One held C1 actor per request; no caller-supplied executable, PID or path."""
    need(action in ('READ_MAS_LINKS', 'READ_TARGET', 'READ_SOURCE_STOPPED',
                    'READ_GUEST_BRIDGE', 'ENSURE_ROOM', 'CAPTURE_BEGIN', 'CAPTURE_END',
                    'DEVICE_BASELINE', 'READ_ANDROID_DEVICE', 'REFRESH_OWNER_SESSION'))
    answer = control.call('MATRIX', {'action': action, **fields})
    need(answer['generationId'] == context['targetGeneration'] and
         answer['manifestSha256'] == context['manifest']['sha256'] and
         answer['phase'] == context['targetPhase'] and
         answer['invocationId'] == context['invocationId'] and
         answer['runtimeFingerprint'] == context['manifest']['runtimeFingerprint'],
         'Owner native result lost target/phase/selected graph authority')
    return answer


def selected_target(control, context, process):
    need(process in ('livekit', 'postgres'))
    result = owner_readback(control, context, 'READ_TARGET', process=process)
    manifest = json.loads(private(context['manifest']['path']))
    name = selected_r9_member(context, context['targetGeneration'], context['targetPhase'])
    spec = next(item for item in manifest['processes'] if item['id'] == process)
    need(result['process'] == process and result['deployment'] == name and
         HEX.fullmatch(result['containerId']) and
         result['imageId'] == spec['imageId'] and
         result['running'] is True and
         set(result['networks']) ==
            {'p0v3-live-' + name + '-' + network for network in spec['networks']} and
         all(ipaddress.ip_address(address).is_private for address in result['networks'].values()),
         'Original selected live native process differs from sealed manifest')
    return result


def stopped_source(control, context, source, isolation):
    result = owner_readback(control, context, 'READ_SOURCE_STOPPED')
    need(result['sourceGenerationId'] == source['sourceGenerationId'] and
         result['sourceDeployment'] == source['sourceDeployment'] and
         result['sourceRecipeSha256'] == source['sourceRecipeSha256'] and
         result['sourceStoppedProofSha256'] == isolation['sourceStoppedProofSha256'] and
         result['sourceContainers'] == source['sourceContainers'] and
         set(result['stoppedContainers']) == set(source['sourceContainers']) and
         all(result['stoppedContainers'][name] == {'id': cid, 'running': False, 'pid': 0}
             for name, cid in source['sourceContainers'].items()),
         'Owner-held original source CID resumed or stopped source proof changed')
    return result


def admitted_original_session(context, original, phase, *, verify_issuer=True):
    """C1's original INSTALL PKCE custody, inherited into a selected RESTORE target.

    The same-phase Element native result authenticates source readback; RESTORE is not
    an extra PKCE owner enrollment. C1 binds original issuance and refresh lineage.
    """
    raw = private(context['freshOriginalSessionFile'], 8192)
    receipt_bytes = private(context['freshOriginalSessionReceiptFile'], 65536)
    receipt = json.loads(receipt_bytes)
    need(set(receipt) == {'schemaVersion', 'phase', 'sourceGenerationId', 'targetGenerationId',
                          'selectedManifestSha256', 'sourceRecipeSha256', 'ownerUserId',
                          'ownerMasSubject', 'registeredClientId', 'privateTokenSha256',
                          'pkceIssuanceSha256', 'elementNativeInvocationId', 'elementNativeResultSha256'} and
         receipt['schemaVersion'] == 1 and receipt['phase'] == phase == context['targetPhase'] and
         receipt['sourceGenerationId'] == original['sourceGenerationId'] and
         receipt['targetGenerationId'] == context['targetGeneration'] and
         receipt['selectedManifestSha256'] == context['manifest']['sha256'] and
         receipt['sourceRecipeSha256'] == original['sourceRecipeSha256'] and
         receipt['ownerUserId'] == original['matrixUserId'] and
         receipt['ownerMasSubject'] == original['masSubject'] and
         receipt['registeredClientId'] == '01J00000000000000000000001' and
         all(HEX.fullmatch(receipt[name]) for name in
             ('privateTokenSha256', 'pkceIssuanceSha256', 'elementNativeResultSha256')) and
         re.fullmatch(r'case-[a-f0-9-]{36}', receipt['elementNativeInvocationId']) and
         re.fullmatch(rb'[A-Za-z0-9._~+/=-]{40,8192}', raw) and sha(raw) == receipt['privateTokenSha256'],
         'Matrix owner bearer lacks original INSTALL PKCE and current target lineage')
    if verify_issuer:
        need(matrix_get(context, '/_matrix/client/v3/account/whoami', raw.decode('ascii'))['user_id'] ==
             original['matrixUserId'], 'Private selected Caddy rejected original owner bearer before baseline')
    return receipt


def refresh_original_session(context, original, phase, control, root, sequence):
    """Owner-rotated one-use MAS refresh, never a QClient POST or in-place token rewrite.

    C1 alone chooses the next refresh credential under its generation lock. The spool ACK
    returns only a sequence and hashes; fixed versioned case-local files are consumed
    AFTER ACK. A missing ACK is uncertain and cannot be retried by this adapter.
    """
    need(type(sequence) is int and sequence in (2, 3, 4) and
         context['freshOriginalSessionFile'] == str(root / 'owner-proofs' /
             ('matrix-original-owner-session.token' if sequence == 2 else
              'matrix-original-owner-session-' + str(sequence - 1) + '.token')))
    previous = private(context['freshOriginalSessionReceiptFile'], 65536)
    current = admitted_original_session(context, original, phase, verify_issuer=False)
    need(current['privateTokenSha256'] == sha(private(context['freshOriginalSessionFile'], 8192)) and
         current['sourceGenerationId'] == original['sourceGenerationId'] and
         current['ownerMasSubject'] == original['masSubject'] and
         current['phase'] == phase == context['targetPhase'])
    answer = owner_readback(control, context, 'REFRESH_OWNER_SESSION',
                            priorSessionReceiptSha256=sha(previous))
    token_path = root / 'owner-proofs' / ('matrix-original-owner-session-' + str(sequence) + '.token')
    receipt_path = root / 'owner-proofs' / ('matrix-original-owner-session-' + str(sequence) + '.json')
    raw = private(token_path, 8192)
    receipt_bytes = private(receipt_path, 65536)
    next_receipt = json.loads(receipt_bytes)
    need(answer['sequence'] == sequence and
         answer['priorSessionReceiptSha256'] == sha(previous) and
         answer['sessionReceiptSha256'] == sha(receipt_bytes) and
         answer['sessionTokenSha256'] == sha(raw) != current['privateTokenSha256'] and
         set(next_receipt) == set(current) and
         all(next_receipt[k] == current[k] for k in set(current) - {'privateTokenSha256'}) and
         next_receipt['privateTokenSha256'] == sha(raw),
         'Owner MAS refresh did not produce a new same-original case-bound session')
    context['freshOriginalSessionFile'] = str(token_path)
    context['freshOriginalSessionReceiptFile'] = str(receipt_path)
    admitted_original_session(context, original, phase)


def device_baseline(context, original, control):
    """BEFORE official login, owner snapshots actual Synapse issuer sessions for owner.

    Neither a case-selected device ID nor the QClient's UI string enters this request.
    The owner verifies the protected original account token and journals the baseline.
    """
    receipt = owner_readback(control, context, 'DEVICE_BASELINE')
    need(receipt['ownerUserId'] == original['matrixUserId'] and
         receipt['sourceGenerationId'] == original['sourceGenerationId'] and
         receipt['sourceRecipeSha256'] == original['sourceRecipeSha256'] and
         HEX.fullmatch(receipt['baselineSha256']) and
         type(receipt['deviceCount']) is int and receipt['deviceCount'] >= 1,
         'Original account issuer baseline missing BEFORE official Android login')
    return receipt['baselineSha256']


def native_oracle(context, original, phase, control, baseline_sha, ui_device_id):
    """AFTER login, owner derives exactly one NEW device from its held issuer baseline.

    The owner writes a protected result before spool ACK. QClient independently checks
    the real official Element X UI ID, original event/media and native MAS subjects.
    """
    observed = owner_readback(control, context, 'READ_ANDROID_DEVICE', baselineSha256=baseline_sha)
    raw = private(context['nativeObservationFile'])
    receipt = json.loads(raw)
    need(observed['nativeObservationSha256'] == sha(raw) and
         observed['baselineSha256'] == baseline_sha and
         observed['ownerUserId'] == original['matrixUserId'] and
         observed['deviceId'] == receipt['deviceId'] == ui_device_id and
         receipt['baselineSha256'] == baseline_sha and
         receipt['ownerUserId'] == original['matrixUserId'] and
         receipt['nativeDeviceSource'] == 'SYNAPSE_AUTHENTICATED_NEW_DEVICE',
         'Android device not newly issued to ORIGINAL owner after pre-login snapshot')
    need(set(receipt) >= {'phase', 'generationId', 'matrixUserId', 'roomId', 'eventId',
                          'cipherSha256', 'masSubject', 'deniedRoomId', 'deniedStatus', 'deviceId'})
    for field in ('matrixUserId', 'roomId', 'eventId', 'cipherSha256', 'masSubject'):
        need(receipt[field] == original[field], 'Original Matrix/MAS source oracle changed')
    need(receipt['deniedRoomId'] == original['forbiddenRoomId'] and
         receipt['deniedStatus'] in (403, 404), 'Original private room must deny authenticated owner')
    need(receipt['phase'] == phase and
         (HEX.fullmatch(receipt['sourceIsolationProofSha256']) if phase == 'RESTORE' else
          receipt.get('sourceIsolationProofSha256') is None) and
         re.fullmatch(r'[A-Z0-9]{8,80}', receipt['deviceId']))
    token = private(context['freshOriginalSessionFile']).decode('ascii').strip()
    need(re.fullmatch(r'[A-Za-z0-9._~+/=-]{40,8192}', token), 'Original account token unavailable')
    whoami = matrix_get(context, '/_matrix/client/v3/account/whoami', token)
    need(whoami['user_id'] == original['matrixUserId'], 'Original Android subject changed')
    room = quote(original['roomId'], safe='')
    event_id = quote(original['eventId'], safe='')
    event = matrix_get(context, '/_matrix/client/v3/rooms/' + room + '/event/' + event_id, token)
    ciphertext = event['content']['ciphertext'].encode('ascii')
    need(event['event_id'] == original['eventId'] and event['room_id'] == original['roomId'] and
         event['sender'] == original['matrixUserId'] and event['type'] == 'm.room.encrypted' and
         event['content']['algorithm'] == original['algorithm'] == 'm.megolm.v1.aes-sha2' and
         event['content']['session_id'] == original['sessionId'] and
         sha(ciphertext) == original['cipherSha256'],
         'Original encrypted event ID/ciphertext no longer exists')
    # The SAME original subject is forbidden to inspect the separately retained private room.
    matrix_get(context, '/_matrix/client/v3/rooms/' + quote(original['forbiddenRoomId'], safe='') +
               '/event/' + quote(original['forbiddenEventId'], safe=''), token, receipt['deniedStatus'])
    media = re.fullmatch(r'mxc://matrix[.]datamancy[.]net/([A-Za-z0-9_-]{8,220})', original['mediaUri'])
    need(media is not None and HEX.fullmatch(original['mediaSha256']))
    media_path = '/_matrix/client/v1/media/download/matrix.datamancy.net/' + media.group(1)
    need(sha(matrix_get(context, media_path, token, parse_json=False)) == original['mediaSha256'],
         'Original authenticated media bytes changed on restored Matrix target')
    matrix_get(context, media_path, 'invalid-original-matrix-token', expected=401)
    need(re.fullmatch(r'q-[a-f0-9]{12}', receipt['generationId']) and
         original['sourceStore'] == 'CANONICAL_V2' and
         receipt['generationId'] == context['targetGeneration'])
    postgres = selected_target(control, context, 'postgres')
    observed = owner_readback(control, context, 'READ_MAS_LINKS')
    principals = observed['subjects']
    need(observed['containerId'] == postgres['containerId'] and
         set(principals) == {'owner', 'reader'} and
         all(set(principals[who]) == {'upstreamSubject', 'nativeSubject'} and
             str(uuid.UUID(principals[who]['nativeSubject'])) == principals[who]['nativeSubject']
             for who in principals) and
         principals['owner']['nativeSubject'] == original['masSubject'] == receipt['masSubject'] and
         principals['reader']['nativeSubject'] == original['masReaderSubject'] and
         principals['owner']['upstreamSubject'] != principals['reader']['upstreamSubject'] and
         all(re.fullmatch(r'[0-9a-f-]{36}', principals[who]['upstreamSubject'])
             for who in principals),
         'Original MAS native account or upstream link was replaced')
    return receipt


def _pcap_events(data, client, turn, sfu):
    """Parse kernel-observed TURN UDP; never return STUN USERNAME, credentials or payload.

    RFC 5389/5766 allocation and nominated channel are verified from BOTH directions.
    Classic pcap link types Ethernet/SLL/SLL2 only; malformed/truncated captures fail closed.
    """
    need(len(data) >= 24 and len(data) <= 32 * 1024 * 1024)
    magic = data[:4]
    need(magic in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4'))
    endian = 'little' if magic == b'\xd4\xc3\xb2\xa1' else 'big'
    number = lambda raw: int.from_bytes(raw, endian)
    need(number(data[4:6]) == 2 and number(data[6:8]) == 4 and
         number(data[16:20]) == 512)
    link = number(data[20:24])
    need(link in (1, 113, 276))
    events = []
    at = 24
    while at < len(data):
        need(at + 16 <= len(data))
        size = number(data[at + 8:at + 12])
        need(0 < size <= 640 and at + 16 + size <= len(data))
        frame = data[at + 16:at + 16 + size]
        at += 16 + size
        if link == 1:
            need(len(frame) >= 14)
            ip = frame[14:] if frame[12:14] == b'\x08\x00' else b''
        elif link == 113:
            need(len(frame) >= 16)
            ip = frame[16:] if frame[14:16] == b'\x08\x00' else b''
        else:
            need(len(frame) >= 20)
            ip = frame[20:] if frame[:2] == b'\x08\x00' else b''
        if len(ip) < 28 or ip[0] >> 4 != 4:
            continue
        ihl = (ip[0] & 15) * 4
        need(20 <= ihl <= 60 and len(ip) >= ihl + 8 and not (int.from_bytes(ip[6:8], 'big') & 0x3fff))
        if ip[9] != 17:
            continue
        src = str(ipaddress.IPv4Address(ip[12:16]))
        dst = str(ipaddress.IPv4Address(ip[16:20]))
        sport, dport = (int.from_bytes(ip[i:i + 2], 'big') for i in (ihl, ihl + 2))
        if not ((src == client and dst == turn and dport == 3478) or
                (src == turn and dst == client and sport == 3478)):
            continue
        payload = ip[ihl + 8:]
        need(len(payload) >= 4)
        events.append((src == client, sport if src == client else dport, payload))
    need(at == len(data))
    allocations, bindings, nominees, media = {}, {}, set(), {}
    def stun(payload):
        if len(payload) < 20 or payload[4:8] != b'\x21\x12\xa4\x42' or payload[0] & 0xc0:
            return None
        kind = int.from_bytes(payload[:2], 'big')
        length = int.from_bytes(payload[2:4], 'big')
        need(length % 4 == 0 and length <= 4096 and 20 + length <= len(payload))
        method = (kind & 0x000f) | ((kind & 0x00e0) >> 1) | ((kind & 0x3e00) >> 2)
        klass = ((kind >> 4) & 1) | ((kind >> 7) & 2)
        attrs = {}
        index = 20
        while index < 20 + length:
            need(index + 4 <= len(payload))
            attribute = int.from_bytes(payload[index:index + 2], 'big')
            size = int.from_bytes(payload[index + 2:index + 4], 'big')
            need(index + 4 + size <= len(payload))
            if attribute in (0x000c, 0x0012, 0x0025):
                attrs[attribute] = payload[index + 4:index + 4 + size]
            index += 4 + (size + 3) // 4 * 4
        # Only the transaction ID leaves this parser; authentication attributes never do.
        return method, klass, payload[8:20], attrs
    for outgoing, client_port, payload in events:
        decoded = stun(payload) if payload[:2] < b'\x40\x00' else None
        if decoded is not None:
            method, klass, tx, attrs = decoded
            key = (client_port, tx)
            if method == 3 and klass == 0 and outgoing:
                allocations[key] = False
            if method == 3 and klass == 2 and not outgoing and key in allocations:
                allocations[key] = True
            if method == 9 and klass == 0 and outgoing:
                channel, peer = attrs.get(0x000c, b''), attrs.get(0x0012, b'')
                if len(channel) == 4 and len(peer) >= 8 and peer[1] == 1:
                    channel_id = int.from_bytes(channel[:2], 'big')
                    peer_ip = str(ipaddress.IPv4Address(bytes(a ^ b for a, b in zip(peer[4:8], b'\x21\x12\xa4\x42'))))
                    peer_port = int.from_bytes(peer[2:4], 'big') ^ 0x2112
                    if 0x4000 <= channel_id <= 0x7fff and peer_ip == sfu and 50000 <= peer_port <= 50020:
                        bindings[key] = (channel_id, peer_port, False)
            if method == 9 and klass == 2 and not outgoing and key in bindings:
                ch, port, _ = bindings[key]
                bindings[key] = (ch, port, True)
            continue
        channel = int.from_bytes(payload[:2], 'big')
        if not 0x4000 <= channel <= 0x7fff:
            continue
        length = int.from_bytes(payload[2:4], 'big')
        need(length <= len(payload) - 4)
        inner = payload[4:4 + length]
        ice = stun(inner) if len(inner) >= 20 and inner[0] & 0xc0 == 0 else None
        if ice is not None and ice[0:2] == (1, 0) and 0x0025 in ice[3]:
            nominees.add((client_port, channel, ice[2]))
        elif ice is None and len(inner) >= 40 and inner[0] in range(0x80, 0xc0):
            pair = media.setdefault((client_port, channel), [0, 0])
            pair[0 if outgoing else 1] += length
    approved = {(port, ch, tx) for (port, _), (ch, peer, ok) in bindings.items() if ok and
                peer in range(50000, 50021) and any(p == port and accepted for (p, _), accepted in allocations.items())
                for nominated_port, nominated_ch, tx in nominees if nominated_port == port and nominated_ch == ch and
                all(value > 1024 for value in media.get((port, ch), (0, 0)))}
    need(len(approved) == 1, 'No allocated, channel-bound, nominated two-way TURN media path')
    port, channel, transaction = approved.pop()
    selected_media = media[(port, channel)]
    digest = sha(client.encode() + turn.encode() + sfu.encode() + port.to_bytes(2, 'big') +
                 channel.to_bytes(2, 'big') + transaction)
    return {'nominatedPairDigest': digest, 'iceLocalCandidateType': 'relay',
            'iceBytesSent': selected_media[0], 'iceBytesReceived': selected_media[1],
            'turnSocketObservationSha256': sha(compact_turn_observation(digest, selected_media, client, turn, sfu))}


def compact_turn_observation(digest, media, client, turn, sfu):
    return json.dumps({'nomination': digest, 'mediaBytes': media, 'client': client,
                       'turn': turn, 'sfu': sfu}, sort_keys=True, separators=(',', ':')).encode()


def _guest_rule(line, chain, destination, protocol, port, verdict):
    """Parse actual ANDROID guest iptables -S rule arguments, never a comment or claim."""
    args = line.split()
    if len(args) < 10 or args[:2] != ['-A', chain]:
        return False
    fields = {}
    for index, token in enumerate(args[:-1]):
        if token in ('-d', '-p', '--dport', '-j', '-m'):
            if token in fields:
                return False
            fields[token] = args[index + 1]
    try:
        destination_match = ipaddress.ip_network(fields['-d'], strict=False) == ipaddress.ip_network(destination + '/32')
    except (ValueError, KeyError):
        return False
    return (destination_match and fields.get('-p') == protocol and
            fields.get('--dport') == str(port) and fields.get('-j') == verdict and
            set(args[2:]) <= {'-d', '-p', '--dport', '-j', '-m', *fields.values()})


def _guest_snapshot(android, policy):
    """Only guest ADB kernel readback; host nft or nsenter(QEMU) is NOT guest proof."""
    binary = '/system/bin/iptables'
    chain, nat_chain = policy['guestFilterChain'], policy['guestNatChain']
    filter_rules = device(android, 'shell', binary, '-w', '5', '-t', 'filter', '-S', chain).decode().splitlines()
    nat_rules = device(android, 'shell', binary, '-w', '5', '-t', 'nat', '-S', nat_chain).decode().splitlines()
    need(len(filter_rules) == 5 and filter_rules[0] == '-N ' + chain and
         len(nat_rules) == 3 and nat_rules[0] == '-N ' + nat_chain and
         _guest_rule(filter_rules[1], chain, policy['turnAddress'], 'udp', 3478, 'ACCEPT') and
         _guest_rule(filter_rules[2], chain, policy['turnAddress'], 'tcp', 5349, 'ACCEPT') and
         _guest_rule(filter_rules[3], chain, policy['turnAddress'], 'tcp', 7880, 'DROP') and
         _guest_rule(filter_rules[4], chain, policy['turnAddress'], 'udp', '50000:50020', 'DROP'),
         'Guest output TURN isolation/active direct-path DROP rules missing')
    for line, protocol, port in ((nat_rules[1], 'udp', 3478), (nat_rules[2], 'tcp', 5349)):
        parts = line.split()
        need(parts[:2] == ['-A', nat_chain] and '-d' in parts and '-p' in parts and
             '--dport' in parts and '--to-destination' in parts and '-j' in parts and
             parts[parts.index('-p') + 1] == protocol and
             ipaddress.ip_network(parts[parts.index('-d') + 1], strict=False) ==
             ipaddress.ip_network(policy['caddyClientIp'] + '/32') and
             parts[parts.index('--dport') + 1] == str(port) and
             parts[parts.index('--to-destination') + 1] == policy['turnAddress'] + ':' + str(port) and
             parts[parts.index('-j') + 1] == 'DNAT',
             'Android original rtc host was not scoped DNAT to native LiveKit guest-facing IP')
    for table, target in (('filter', chain), ('nat', nat_chain)):
        hooked = device(android, 'shell', binary, '-w', '5', '-t', table, '-S', 'OUTPUT').decode().splitlines()
        need(hooked.count('-A OUTPUT -j ' + target) == 1, 'Guest output hook changed or duplicated')
    lines = device(android, 'shell', binary, '-w', '5', '-t', 'filter', '-L', chain,
                   '-n', '-v', '-x').decode().splitlines()
    counters = [item.split() for item in lines if re.match(r'^\s*\d+\s+\d+\s+', item)]
    need(len(counters) == 4 and [item[2] for item in counters] ==
         ['ACCEPT', 'ACCEPT', 'DROP', 'DROP'])
    observed = [int(item[0]) for item in counters]
    nat_lines = device(android, 'shell', binary, '-w', '5', '-t', 'nat', '-L', nat_chain,
                       '-n', '-v', '-x').decode().splitlines()
    nat_counters = [item.split() for item in nat_lines if re.match(r'^\s*\d+\s+\d+\s+', item)]
    need(len(nat_counters) == 2 and [item[2] for item in nat_counters] == ['DNAT', 'DNAT'])
    observed += [int(item[0]) for item in nat_counters]
    need(all(value >= 0 for value in observed))
    return observed


def _guest_iptables(android, *args):
    return device(android, 'shell', '/system/bin/iptables', '-w', '5', *args)


def guest_dns(android, caddy_ip):
    """Official emulator resolver, not host /etc/hosts, must route ONLY original hosts."""
    resolver = device(android, 'shell', 'getprop', 'net.dns1').decode().strip()
    need(ipaddress.ip_address(resolver).is_private and resolver != caddy_ip,
         'Android guest uses public or target-Caddy DNS server')
    for host in sorted(HOSTS):
        reply = subprocess.run([android['adb'], '-s', android['serial'], 'shell', 'ping',
                                '-c', '1', '-W', '1', host], capture_output=True, timeout=6,
                               env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        need(len(reply.stdout) < 2048 and len(reply.stderr) < 2048)
        first = reply.stdout.decode(errors='replace').splitlines()[:1]
        match = re.search(r'\(([0-9]{1,3}(?:\.[0-9]{1,3}){3})\)', first[0]) if first else None
        need(match is not None and str(ipaddress.IPv4Address(match.group(1))) == caddy_ip,
             'Android original-hostname DNS did not resolve only the audited target Caddy /32')
    unknown = subprocess.run([android['adb'], '-s', android['serial'], 'shell', 'ping', '-c', '1', '-W', '1',
                              'foreign-qualification.example.invalid'], capture_output=True, timeout=6,
                             env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    need(unknown.returncode != 0 and b'PING ' not in unknown.stdout and
         len(unknown.stdout) < 2048 and len(unknown.stderr) < 2048,
         'Unapproved Android DNS name resolved or bypassed scoped responder')
    return {'resolver': resolver, 'approvedHosts': sorted(HOSTS), 'caddyIp': caddy_ip}


class GuestTurnLease:
    """Native Android guest-kernel policy. Host nft/nsenter never proves guest rules.

    The original intent and guest rules remain held until target-stop/isolation and A13
    client-netns teardown. This adapter NEVER removes rules merely because a callback
    returned or the call ended; uncertain effects remain a durable admission fence.
    """
    def __init__(self, context, android, original, receipt, invocation, root, role, control):
        need(role in ('owner', 'reader'))
        self.android = android
        self.control = control
        outer_bytes = private(context['qualificationTurnPolicyFile'])
        outer = json.loads(outer_bytes)
        generation = receipt['generationId']
        need(outer['generationId'] == generation and outer['invocationId'] == invocation['invocationId'] and
             outer['clientNetwork'] == 'qualification-web' and outer['rtcHost'] == 'matrix-rtc.datamancy.net' and
             outer['udpPort'] == 3478 and outer['tlsPort'] == 5349 and
             outer['deniedTcpPort'] == 7880 and outer['deniedUdpStart'] == 50000 and
             outer['deniedUdpEnd'] == 50020 and
             all(HEX.fullmatch(outer[key]) for key in ('rulesSha256', 'nativeRulesReadbackSha256')),
             'A13 typed original-generation QClient policy lease missing')
        need(all(ipaddress.ip_address(outer[key]).is_private for key in
                 ('caddyClientIp', 'livekitClientIp')) and
             outer['caddyClientIp'] != outer['livekitClientIp'])
        native = control.gate['client']
        bridge = owner_readback(control, context, 'READ_GUEST_BRIDGE', role=role)
        self.intent = root / ('android-turn-policy.json' if role == 'owner' else 'android-turn-policy-reader.json')
        need(control.gate['mode'] == 'QCLIENT_RUNNER' and
             outer['containerId'] == native['containerId'] == bridge['containerId'] and
             outer['containerPid'] == native['pid'] == bridge['containerPid'] and
             outer['containerNetnsInode'] == native['netnsInode'] == bridge['containerNetnsInode'] ==
                bridge['emulatorHostNetnsInode'] == os.stat('/proc/self/ns/net').st_ino and
             bridge['serial'] == android['serial'] and bridge['role'] == role and
             bridge['avd'] == ('p0v3-api' + invocation['variant'][3:] +
                              ('-reader' if role == 'reader' else '')) and
             bridge['guestPolicyFile'] == str(self.intent) and
             bridge['policySha256'] == sha(outer_bytes) and
             native['clientIp'] == context['androidBridgeAddress'] and
             int(outer['containerPid']) > 1 and int(bridge['emulatorHostPid']) > 1 and
             HEX.fullmatch(bridge['guestBridgeSha256']),
             'A13 owner-held native QEMU parent/bridge/guest policy changed')
        target = selected_target(control, context, 'livekit')
        name = selected_r9_member(context, generation)
        networks = target['networks']
        turn_network = 'p0v3-live-' + name + '-qualification-web'
        sfu_network = 'p0v3-live-' + name + '-rtc-data'
        need(turn_network in networks and sfu_network in networks and
             networks[turn_network] == outer['livekitClientIp'])
        sfu_ip = networks[sfu_network]
        tag = sha((generation + ':' + invocation['invocationId'] + ':' + android['serial'] + ':' + role).encode())[:12].upper()
        self.policy = {'schemaVersion': 1, 'generationId': generation,
            'invocationId': invocation['invocationId'], 'role': role, 'serial': android['serial'],
            'phase': receipt['phase'], 'guestFilterChain': 'P0V3F' + tag,
            'guestNatChain': 'P0V3N' + tag, 'rtcHost': 'matrix-rtc.datamancy.net',
            'caddyClientIp': outer['caddyClientIp'], 'turnAddress': outer['livekitClientIp'],
            'sfuAddress': sfu_ip, 'androidBridgeAddress': native['clientIp'],
            'outerLeaseSha256': sha(outer_bytes), 'guestBridgeSha256': bridge['guestBridgeSha256'],
            'livekitContainerId': target['containerId']}
        self.source = original
        self.native = receipt

    def __enter__(self):
        # No guest mutation before the same invocations immutable intent is durably saved.
        save(self.intent, self.policy)
        device(self.android, 'root')  # Only dedicated, pinned original QEMU emulator.
        device(self.android, 'wait-for-device', timeout=90)
        need(device(self.android, 'shell', 'id', '-u').decode().strip() == '0' and
             device(self.android, 'shell', 'getprop', 'ro.kernel.qemu').decode().strip() == '1' and
             device(self.android, 'shell', 'getprop', 'ro.build.version.sdk').decode().strip() in ('34', '36'),
             'Not root in the pinned official Android TEST guest')
        dns = guest_dns(self.android, self.policy['caddyClientIp'])
        self.dnsFile = self.intent.parent / ('android-turn-dns-' + self.policy['role'] + '.json')
        save(self.dnsFile, dns)
        tool = device(self.android, 'shell', 'sha256sum', '/system/bin/iptables').decode().split()
        need(len(tool) == 2 and tool[1] == '/system/bin/iptables' and
             HEX.fullmatch(self.android['guestIptablesSha256']) and
             tool[0] == self.android['guestIptablesSha256'],
             'Guest kernel netfilter tool absent/changed; do not claim a host firewall is guest isolation')
        p = self.policy; nat = p['guestNatChain']; flt = p['guestFilterChain']
        _guest_iptables(self.android, '-t', 'nat', '-N', nat)
        _guest_iptables(self.android, '-t', 'filter', '-N', flt)
        for proto, port in (('udp', '3478'), ('tcp', '5349')):
            _guest_iptables(self.android, '-t', 'nat', '-A', nat, '-d', p['caddyClientIp'],
                            '-p', proto, '--dport', port, '-j', 'DNAT',
                            '--to-destination', p['turnAddress'] + ':' + port)
        for proto, port, action in (('udp', '3478', 'ACCEPT'), ('tcp', '5349', 'ACCEPT'),
                                    ('tcp', '7880', 'DROP'), ('udp', '50000:50020', 'DROP')):
            _guest_iptables(self.android, '-t', 'filter', '-A', flt, '-d', p['turnAddress'],
                            '-p', proto, '--dport', port, '-j', action)
        _guest_iptables(self.android, '-t', 'nat', '-A', 'OUTPUT', '-j', nat)
        _guest_iptables(self.android, '-t', 'filter', '-A', 'OUTPUT', '-j', flt)
        self.before = _guest_snapshot(self.android, p)
        return self

    def __exit__(self, _kind, _error, _traceback):
        # Deliberately no policy teardown: the source cannot resume before held target
        # stop/isolation, QClient shutdown and controller-issued exact guest retirement.
        pass

    def proof(self):
        after = _guest_snapshot(self.android, self.policy)
        need(after[0] > self.before[0] and after[2] > self.before[2] and after[3] > self.before[3] and
             after[4] > self.before[4],
             'Guest original-hostname TURN DNAT/return or direct-SFU denial missing')
        return {'policySha256': sha(private(self.intent)), 'dnsSha256': sha(private(self.dnsFile)),
                'before': self.before, 'after': after, 'serial': self.android['serial'],
                'role': self.policy['role']}


class NativeTurnCapture:
    """Feature-owned bounded packet collector started BEFORE official Android call UI."""
    def __init__(self, context, original, receipt, guest, control):
        self.context, self.original, self.receipt, self.guest, self.control = context, original, receipt, guest, control
        policy = guest.policy
        self.policy = policy
        generation = receipt['generationId']
        need(policy['generationId'] == generation and policy['role'] == 'owner' and
             policy['androidBridgeAddress'] == context['androidBridgeAddress'] and
             policy['turnAddress'] != policy['sfuAddress'] and
             all(ipaddress.ip_address(policy[key]).is_private for key in
                 ('androidBridgeAddress', 'turnAddress', 'sfuAddress', 'caddyClientIp')) and
             len({policy[key] for key in ('androidBridgeAddress', 'turnAddress', 'sfuAddress', 'caddyClientIp')}) == 4,
             'Foreign or incomplete native Android RTC guest policy')
        target = selected_target(control, context, 'livekit')
        name = selected_r9_member(context, generation)
        networks = target['networks']
        need(networks['p0v3-live-' + name + '-qualification-web'] == policy['turnAddress'] and
             networks['p0v3-live-' + name + '-rtc-data'] == policy['sfuAddress'] and
             target['containerId'] == policy['livekitContainerId'])
        self.before = _guest_snapshot(guest.android, policy)
        self.capture = None
        self.media = None

    def __enter__(self):
        # Owner starts an exact-CID bounded capture BEFORE the official Android UI call;
        # only its immutable handle returns. No raw pcap or host PID enters QClient.
        started = owner_readback(self.control, self.context, 'CAPTURE_BEGIN',
                                 roomId=self.original['roomId'])
        need(started['containerId'] == self.policy['livekitContainerId'] and
             HEX.fullmatch(started['captureId']) and started['started'] is True)
        self.capture = started['captureId']
        return self

    def __exit__(self, _kind, _error, _traceback):
        # Even on UI failure request exact capture retirement. A missing/uncertain ACK
        # leaves the owner-held case fenced; it is NEVER retried with a new capture ID.
        need(self.capture is not None)
        stopped = owner_readback(self.control, self.context, 'CAPTURE_END', captureId=self.capture)
        need(stopped['captureId'] == self.capture and
             stopped['containerId'] == self.policy['livekitContainerId'] and
             stopped['stopped'] is True and stopped['kernelPacketsDropped'] == 0 and
             stopped['truncated'] is False and HEX.fullmatch(stopped['pcapSha256']),
             'Owner-held TURN capture incomplete or uncertain')
        self.media = stopped['media']

    def proof(self):
        after = _guest_snapshot(self.guest.android, self.policy)
        need(after[0] > self.before[0] and after[2] > self.before[2] and after[3] > self.before[3] and
             after[4] > self.before[4],
             'Guest-kernel original-hostname DNAT or active direct-path denials absent')
        # The owner independently parses the bounded in-memory pcap, validates exact
        # packet direction, STUN allocation, nominated channel and active media bytes.
        need(self.media is not None and self.media['captureId'] == self.capture and
             self.media['clientAddress'] == self.policy['androidBridgeAddress'] and
             self.media['turnAddress'] == self.policy['turnAddress'] and
             self.media['sfuAddress'] == self.policy['sfuAddress'])
        media = dict(self.media)
        media['networkIsolationSha256'] = sha(json.dumps({'generation': self.receipt['generationId'],
             'guestPolicy': sha(private(self.guest.intent)), 'before': self.before, 'after': after},
             sort_keys=True, separators=(',', ':')).encode())
        media['generationId'] = self.receipt['generationId']
        media['roomId'] = self.original['roomId']
        media['matrixUserId'] = self.original['matrixUserId']
        media['deviceId'] = self.receipt['deviceId']
        media['phase'] = self.receipt['phase']
        media['listenerHost'] = 'matrix-rtc.datamancy.net'
        media['listenerPort'] = 3478
        media['clientAddress'] = self.policy['androidBridgeAddress']
        media['sfuAddress'] = self.policy['sfuAddress']
        return media


def negative_direct_route(android, sfu):
    """Active guest egress probe; native nft DROP counters must independently increment."""
    need(ipaddress.ip_address(sfu).version == 4 and ipaddress.ip_address(sfu).is_private)
    for arguments in (('shell', 'toybox', 'nc', '-z', '-w', '2', sfu, '7880'),
                      ('shell', 'sh', '-c', 'printf x | toybox nc -u -w 1 "$1" 50000',
                       'p0v3-fixed-probe', sfu)):
        reply = subprocess.run([android['adb'], '-s', android['serial'], *arguments],
                               capture_output=True, timeout=10,
                               env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        need(len(reply.stdout) < 1024 and len(reply.stderr) < 1024)
        if arguments[1] == 'toybox':
            need(reply.returncode != 0, 'Direct SFU TCP path unexpectedly reachable')


def relay(report, original, receipt, phase):
    """Accept only THIS invocation's native observed nominated TURN relay + media proof."""
    need(set(report) >= {'generationId', 'phase', 'roomId', 'matrixUserId', 'deviceId',
                         'listenerHost', 'listenerPort', 'clientAddress', 'sfuAddress',
                         'iceLocalCandidateType', 'nominatedPairDigest', 'iceBytesSent',
                         'iceBytesReceived', 'turnSocketObservationSha256', 'networkIsolationSha256'})
    need(report['generationId'] == receipt['generationId'] and report['phase'] == phase and
         report['roomId'] == original['roomId'] and report['matrixUserId'] == original['matrixUserId'] and
         report['deviceId'] == receipt['deviceId'] and report['listenerHost'] == 'matrix-rtc.datamancy.net' and
         report['listenerPort'] == 3478 and report['iceLocalCandidateType'] == 'relay' and
         HEX.fullmatch(report['nominatedPairDigest']) and
         type(report['iceBytesSent']) is int and report['iceBytesSent'] > 1024 and
         type(report['iceBytesReceived']) is int and report['iceBytesReceived'] > 1024 and
         HEX.fullmatch(report['turnSocketObservationSha256']) and
         HEX.fullmatch(report['networkIsolationSha256']) and
         report['turnSocketObservationSha256'] != report['networkIsolationSha256'],
         'Android call has no selected, isolated native TURN relay candidate')
    return report


def prepare_android_rtc_room(context, source, observed, root, control):
    """One original-room native RoomService intent; no participant grant is synthesized.

    The ephemeral room must be explicitly created on a fresh cold target: LiveKit
    auto_create is disabled. Reuse A07 native authorization but retain an independent
    Android-intent fence before effects.
    """
    generation = observed['generationId']
    need(re.fullmatch(r'q-[a-f0-9]{12}', generation))
    selected = selected_target(control, context, 'livekit')
    room = source['roomId']
    # Local intent is durable before invoking the owner; the owner separately journals
    # the exact native RoomService effect before a CreateRoom, including a lost ACK.
    intent = {'generation': generation, 'room': room, 'sourceGeneration': source['sourceGenerationId'],
              'ownerDeviceId': observed['deviceId']}
    intent_sha = save(root / 'livekit-android-create.intent.json', intent)
    answer = owner_readback(control, context, 'ENSURE_ROOM',
        roomId=room, sourceGenerationId=source['sourceGenerationId'],
        ownerDeviceId=observed['deviceId'], intentSha256=intent_sha)
    need(answer['containerId'] == selected['containerId'] and
         answer['roomId'] == room and answer['invalidTokenDenied'] is True and
         answer['nativeRoomReadback'] is True and
         answer['sourceGenerationId'] == source['sourceGenerationId'] and
         answer['ownerIntentSha256'] == intent_sha and
         answer['ownerEffectFenced'] is True,
         'Original LiveKit RoomService effect/readback not owned or uncertain')
    return {'room': room, 'sourceGenerationId': source['sourceGenerationId'],
            'nativeRoomServiceContainer': selected['containerId']}


def execute(request):
    need(request.get('schemaVersion') == 1)
    invocation = request['invocation']
    key = invocation['serviceId']
    phase = invocation['binding']['phase']
    need(key in ORIGINS and invocation['surface'] == 'ANDROID' and
         invocation['variant'] in ('API34', 'API36') and phase in ('INSTALL', 'RESTORE') and
         invocation['journey'] == 'workflow')
    expected = ASSERTIONS | (RESTORE if phase == 'RESTORE' else set())
    need(set(invocation['requiredAssertions']) == expected and request['url'] == ORIGINS[key])
    context = dict(request['context'], targetGeneration=invocation['binding']['generationId'],
                   targetPhase=phase, invocationId=invocation['invocationId'])
    android = context['android']
    adb = Path(android['adb'])
    need(adb.is_absolute() and adb.resolve() == adb and adb.is_file() and
         HEX.fullmatch(android['adbSha256']), 'Android bridge executable not pinned')
    with adb.open('rb') as stream:
        need(hashlib.file_digest(stream, 'sha256').hexdigest() == android['adbSha256'],
             'Android bridge executable changed')
    root = Path(request['artifactDirectory'])
    need(root.is_absolute() and root.resolve() == root and root.is_dir() and
         stat.S_IMODE(root.stat().st_mode) == 0o700 and root.stat().st_uid == os.getuid())
    control = NativeCaseControl(root, invocation['invocationId'], timeout_seconds=1800)
    need(control.gate['mode'] == 'QCLIENT_RUNNER' and
         control.gate['client']['netnsInode'] == os.stat('/proc/self/ns/net').st_ino and
         control.gate['client']['clientIp'] == context['androidBridgeAddress'] and
         HEX.fullmatch(control.gate['client']['containerId']),
         'Android runner did not start in exact owner-held QClient namespace')
    need(device(android, 'shell', 'getprop', 'ro.build.version.sdk').decode().strip() ==
         invocation['variant'][3:] and
         device(android, 'shell', 'getprop', 'ro.kernel.qemu').decode().strip() == '1',
         'Not the selected official API34/API36 emulator')
    pinned = installed_official(android, root)
    source = json.loads(private(context['originalMatrixOracleFile']))
    manifest = json.loads(private(context['manifest']['path']))
    need(sha(private(context['manifest']['path'])) == context['manifest']['sha256'] and
         selected_r9_member(context, invocation['binding']['generationId'], phase) == manifest['name'] and
         manifest['store'] == 'CANONICAL_V2' and source['sourceStore'] == 'CANONICAL_V2' and
         source['sourceDeployment'] == source['sourceGenerationId'] + '-v2',
         'Original Matrix/RTC case or original source belongs to foreign Podman store')
    need(set(source) >= {'sourceGenerationId', 'sourceDeployment', 'sourceContainers',
                         'matrixUserId', 'masSubject', 'roomId', 'roomName',
                         'eventId', 'cipherSha256', 'messageText', 'forbiddenRoomId', 'forbiddenRoomName',
                         'forbiddenEventId', 'recoveryKeySha256'} and HEX.fullmatch(source['recoveryKeySha256']))
    original = request['sourceOracle']
    if phase == 'RESTORE':
        need(isinstance(original, dict) and
             {name: value for name, value in original.items() if name != 'sourceDeviceId'} == source and
             re.fullmatch(r'[A-Z0-9]{8,80}', original['sourceDeviceId']) and
             source['sourceGenerationId'] != invocation['binding']['generationId'],
             'Restored Android subject or original-source binding changed')
        original_bytes = private(context['originalSourceManifestFile'])
        original_spec = json.loads(original_bytes)
        original_binding = original_spec['fragmentBinding']
        need(sha(original_bytes) == source['sourceRecipeSha256'] and
             original_spec['name'] == source['sourceDeployment'] and
             original_spec['store'] == 'CANONICAL_V2' and
             original_spec['volumes'] == manifest['volumes'] and
             original_binding['recipe'] == 'canonical-shared-core-v3' and
             original_binding['phase'] == 'INSTALL' and
             original_binding['resources']['fragments/v3/canonical/r9/index.yaml'] ==
                context['selectedR9Graph']['indexSha256'] and
             original_binding['resources']['fragments/v3/canonical/r9/manifest.yaml'] ==
                context['selectedR9Graph']['manifestSha256'],
             'Original Android Matrix graph/import lineage was replaced')
        bridges = android['scopedBridges']
        need(set(bridges) == HOSTS and all(bridges[host]['originalHost'] == host and
             bridges[host]['port'] == 443 and HEX.fullmatch(bridges[host]['dnsIsolationProofSha256']) and
             HEX.fullmatch(bridges[host]['caAdoptionProofSha256']) for host in HOSTS),
             'Android restore lacks generation-local original-hostname/SNI isolation')
    else:
        need(original is None and 'scopedBridges' not in android and
             source['sourceGenerationId'] == invocation['binding']['generationId'],
             'INSTALL must bind only current ORIGINAL source generation')
    custody = json.loads(private(context['identityCustodyFile']))
    need(custody['username'] == 'owner' and custody['matrixUserId'] == source['matrixUserId'] and
         sha(custody['recoveryKey'].replace(' ', '').encode()) == source['recoveryKeySha256'] and
         re.fullmatch(r'[a-zA-Z0-9]{24,96}', custody['password']))
    refresh_original_session(context, source, phase, control, root, 2)  # Live issuer, even if prepare was delayed.
    baseline_sha = device_baseline(context, source, control)  # BEFORE app login or guest mutation.
    login(android, source, custody, phase)
    ui_device_id = actual_android_device(android, source)
    observed = native_oracle(context, source, phase, control, baseline_sha, ui_device_id)
    need(observed['generationId'] == invocation['binding']['generationId'],
         'Native original target changed after official Element X login')
    original_room(android, source, phase)
    room_shot = root / (key + '-original-room.png')
    room_digest = screenshot(android, room_shot)
    if phase == 'INSTALL':
        source = dict(source, sourceDeviceId=observed['deviceId'])
    if phase == 'RESTORE':
        isolated = private(context['sourceIsolationReceiptFile'])
        isolation = json.loads(isolated)
        need(sha(isolated) == observed['sourceIsolationProofSha256'] and
             isolation['sourceGenerationId'] == source['sourceGenerationId'] and
             isolation['targetGenerationId'] == invocation['binding']['generationId'] and
             isolation['sourceDeployment'] == source['sourceDeployment'] and
             set(isolation['sourceContainers']) == set(source['sourceContainers']),
             'Missing separately retained original source isolation')
        stopped_source(control, context, source, isolation)
        need(observed['deviceId'] != original['sourceDeviceId'], 'Restored Android device identity was reused')
    refresh_original_session(context, source, phase, control, root, 3)
    if key == 'livekit':
        # An independently signed original READER must join from a second actual official
        # Element X installation. A synthetic remote-participant label or SDK-only peer
        # cannot satisfy the official Android call, nor share MatrixRTC's E2EE room key.
        peer = context['peerAndroid']
        peer_adb = Path(peer['adb'])
        need(peer['serial'] != android['serial'] and peer['adb'] == android['adb'] and
             peer['adbSha256'] == android['adbSha256'] and peer_adb == adb and
             peer['apksigner'] == android['apksigner'] and
             peer['apksignerSha256'] == android['apksignerSha256'] and
             device(peer, 'shell', 'getprop', 'ro.build.version.sdk').decode().strip() ==
             invocation['variant'][3:] and
             device(peer, 'shell', 'getprop', 'ro.kernel.qemu').decode().strip() == '1',
             'Original reader has no separate verified official Android emulator')
        if phase == 'RESTORE':
            bridges = peer['scopedBridges']
            need(set(bridges) == HOSTS and all(
                 bridges[host]['originalHost'] == host and bridges[host]['port'] == 443 and
                 HEX.fullmatch(bridges[host]['dnsIsolationProofSha256']) and
                 HEX.fullmatch(bridges[host]['caAdoptionProofSha256']) for host in HOSTS),
                 'Original reader has no isolated, generation-only restored Android bridge')
        else:
            need('scopedBridges' not in peer, 'Original reader INSTALL must not reuse restore bridge')
        peer_pinned = installed_official(peer, root, '-reader')
        need(peer_pinned == pinned and source['matrixReaderId'] != source['matrixUserId'] and
             str(uuid.UUID(source['masReaderSubject'])) == source['masReaderSubject'])
        reader = json.loads(private(context['identityReaderCustodyFile']))
        need(reader['username'] == 'reader' and reader['matrixUserId'] == source['matrixReaderId'] and
             sha(reader['recoveryKey'].replace(' ', '').encode()) == source['readerRecoveryKeySha256'] and
             re.fullmatch(r'[a-zA-Z0-9]{24,96}', reader['password']),
             'Independent original Matrix reader custody was not retained')
        peer_source = dict(source, matrixUserId=source['matrixReaderId'],
                           recoveryKeySha256=source['readerRecoveryKeySha256'])
        login(peer, peer_source, reader, phase)
        reader_device = actual_android_device(peer, peer_source)
        need(reader_device != observed['deviceId'], 'Original owner/reader share Android device identity')
        original_room(peer, peer_source, phase)
        peer_room_shot = root / 'livekit-reader-original-room.png'
        peer_room_digest = screenshot(peer, peer_room_shot)
        room_service = prepare_android_rtc_room(context, source, observed, root, control)
        with GuestTurnLease(context, android, source, observed, invocation, root, 'owner', control) as owner_guest, \
             GuestTurnLease(context, peer, source, observed, invocation, root, 'reader', control) as reader_guest:
            with NativeTurnCapture(context, source, observed, owner_guest, control) as capture:
                for client in (android, peer):
                    negative_direct_route(client, capture.policy['turnAddress'])
                    negative_direct_route(client, capture.policy['sfuAddress'])
                tap(android, 'Join call', 'Start call', 'Join voice call', 'Join video call')
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline and not shown(android, 'Connected|In call|Participants|Leave call'):
                    time.sleep(2)
                # Reader joins the SAME original Matrix room via official Android UI, and
                # both independently signed client sessions expose an encrypted peer.
                tap(peer, 'Join call', 'Start call', 'Join voice call', 'Join video call')
                deadline = time.monotonic() + 90
                while time.monotonic() < deadline and not (
                    shown(android, 'Remote participant|Participants: 2|People: 2') and
                    shown(peer, 'Remote participant|Participants: 2|People: 2')):
                    time.sleep(2)
                for client in (android, peer):
                    need(shown(client, 'Connected|In call|Participants|Leave call') and
                         shown(client, 'Encrypted|Encryption|Secure') and
                         shown(client, 'Remote participant|Participants: 2|People: 2'),
                         'Official Element X did not receive the original encrypted Android peer call')
                    negative_direct_route(client, capture.policy['turnAddress'])
                    negative_direct_route(client, capture.policy['sfuAddress'])
            relay_report = relay(capture.proof(), source, observed, phase)
            owner_guest_proof = owner_guest.proof()
            reader_guest_proof = reader_guest.proof()
            need(relay_report['clientAddress'] != relay_report['sfuAddress'] and
                 owner_guest_proof['policySha256'] != reader_guest_proof['policySha256'],
                 'TURN loopback or reused Android guest kernel policy')
            call_shot = root / 'livekit-official-call.png'
            peer_call_shot = root / 'livekit-reader-official-call.png'
            call_digest = screenshot(android, call_shot)
            peer_call_digest = screenshot(peer, peer_call_shot)
            for client in (android, peer):
                tap(client, 'Leave call', 'End call', 'Hang up')
                need(not shown(client, 'In call|Leave call|End call'),
                     'Original Android RTC participant did not leave the ephemeral call')
    elif key == 'matrix-authentication-service':
        need(shown(android, re.escape(source['matrixUserId'])), 'Original upstream MAS subject not in Android UI')
    elif key == 'synapse':
        need(shown(android, re.escape(source['messageText'])), 'Original homeserver room history not visible')
    elif key == 'element':
        need(shown(android, re.escape(source['roomName'])), 'Original browser-compatible room not in Element X')
    denial(android, source)
    denied_shot = root / (key + '-original-denial.png')
    denied_digest = screenshot(android, denied_shot)
    # The owner rotates again before the final source readback; no stale original
    # bearer or unproven QClient-only refresh can silently qualify a long RTC case.
    refresh_original_session(context, source, phase, control, root, 4)
    need(native_oracle(context, source, phase, control, baseline_sha, ui_device_id) == observed, 'Original native evidence changed during Android UI')
    proof = {'client': pinned, 'api': int(invocation['variant'][3:]), 'serviceId': key,
             'phase': phase, 'sourceGenerationId': source['sourceGenerationId'],
             'matrixUserId': source['matrixUserId'], 'roomId': source['roomId'],
             'eventId': source['eventId'], 'cipherSha256': source['cipherSha256'],
             'masSubject': source['masSubject'], 'deviceId': observed['deviceId'],
             'deniedRoomId': source['forbiddenRoomId']}
    if key == 'livekit':
        proof['roomService'] = room_service
        proof['ownerGuestKernel'] = owner_guest_proof
        proof['readerGuestKernel'] = reader_guest_proof
        proof['readerDeviceId'] = reader_device
        proof['readerMasSubject'] = source['masReaderSubject']
        proof['relay'] = {name: relay_report[name] for name in ('listenerHost', 'listenerPort',
                          'nominatedPairDigest', 'iceLocalCandidateType', 'turnSocketObservationSha256',
                          'networkIsolationSha256', 'iceBytesSent', 'iceBytesReceived')}
    artifact = root / (key + '-official-element-x.json')
    evidence = {artifact.name: save(artifact, proof), room_shot.name: room_digest,
                denied_shot.name: denied_digest}
    if key == 'livekit':
        evidence[call_shot.name] = call_digest
        evidence[peer_room_shot.name] = peer_room_digest
        evidence[peer_call_shot.name] = peer_call_digest
        for guest in (owner_guest, reader_guest):
            evidence[guest.intent.name] = sha(private(guest.intent))
            evidence[guest.dnsFile.name] = sha(private(guest.dnsFile))
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'oracle': source if phase == 'INSTALL' else original,
            'assertions': {name: True for name in sorted(expected)},
            'artifacts': evidence}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        result = execute(json.loads(private(args.request)))
        save(args.result, result)
    except Exception:
        raise SystemExit('Official Element X Android state uncertain; retain original evidence') from None


if __name__ == '__main__':
    main()

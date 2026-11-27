#!/usr/bin/python3
"""Installed official Mastodon Android API34/API36 owner/reader original state UI.

A token-only API emulator or a Chrome page cannot stand in for the official APK.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports/effects')
import argparse
import hashlib
import importlib.util
import json
import ipaddress
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import time
import social_phase_client as social

HELPER_SHA256 = '1cd9ab4c56c178dbed68f7d50540f860e774c59651f28cc1e376d414f0354561'
NATIVE_SHA256 = '51064d74d5ae93a7cd4264590126863be16600eee23249b31993a8a783e87264'
SELF = Path(__file__).resolve()
for name, expected in (('mail_social_qualified.py', HELPER_SHA256),
                       ('mastodon-native.py', NATIVE_SHA256)):
    path = SELF.with_name(name)
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise SystemExit('Mastodon official client dependency changed')
import mail_social_qualified as common
spec = importlib.util.spec_from_file_location('mastodon_native_qualified', SELF.with_name('mastodon-native.py'))
feature = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feature)

PACKAGE = 'org.joinmastodon.android'
APK_SHA256 = '8105d55ed5710b56b8ffb8cabbb7530806656be13ee65e28f4dee14126989b95'
SIGNER_SHA256 = 'a3f19b26da3fe12b0285685f6ecc41515e6a9adcc5530b47c95d847cdae4a7e8'
ASSERTIONS = {'client-login', 'client-workflow', 'client-authorization-denial'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}


def official(android, api, root):
    common.need(android['packageName'] == PACKAGE and android['serial'] and
                common.device(android, 'shell', 'getprop', 'ro.build.version.sdk').decode().strip() == api)
    verified = common.installed_official(android, root, PACKAGE, APK_SHA256, SIGNER_SHA256)
    common.save(root / 'mastodon-android-launch.intent.json',
        {'serial': android['serial'], 'package': PACKAGE, 'installedApkSha256': APK_SHA256,
         'action': 'FIRST_OFFICIAL_APP_LAUNCH'})
    common.device(android, 'shell', 'monkey', '-p', PACKAGE, '-c', 'android.intent.category.LAUNCHER', '1')
    foreground(android)
    return verified


def foreground(android):
    window = common.device(android, 'shell', 'dumpsys', 'activity', 'activities').decode(errors='replace')
    common.need(re.search(r'(?:topResumedActivity|mResumedActivity).*org\.joinmastodon\.android', window),
                'Original client was Chrome or a non-official substitute')


def public_tls_child():
    request = json.loads(sys.stdin.buffer.read(4097))
    common.need(request['host'] == 'social.datamancy.net' and request['port'] == 443 and
                re.fullmatch(r'[a-f0-9]{64}', request['leafSha256']) and
                ipaddress.ip_address(request['address']).is_private)
    # ORDINARY OS WebPKI; no host NSS/Java/private guest CA/Chrome bypass.
    trusted = ssl.create_default_context()
    trusted.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((request['address'], 443), timeout=15) as raw:
        with trusted.wrap_socket(raw, server_hostname=request['host']) as connection:
            common.need(common.digest(connection.getpeercert(binary_form=True)) ==
                        request['leafSha256'], 'Original PUBLIC ACME leaf changed')
    print(json.dumps({'host': request['host'], 'leafSha256': request['leafSha256']},
                     sort_keys=True, separators=(',', ':')))


def public_guest_tls(android, context, original, identity):
    tls = context['hostTls']
    generation = identity['sourceGenerationId']
    revision_path = Path(context['certificateRevisionFile'])
    record_bytes = common.private(revision_path, 65536)
    revision = json.loads(record_bytes)
    native = revision['nativeObservation']
    pinned = Path('/mnt/media/p0-v3/release-generations') / generation / 'credential-revisions/public'
    common.need(revision_path == pinned / (revision['revisionId'] + '.json') and
                common.digest(record_bytes) == context['certificateRevisionSha256'] and
                native['path'] == str(pinned / 'observations' / (revision['revisionId'] + '.json')) and
                common.digest(common.private(native['path'], 65536)) == native['sha256'] and
                revision['schemaVersion'] == 1 and revision['kind'] == 'ACME_PUBLIC' and
                revision['generation'] == generation and
                revision['bundleSha256'] == context['bundleSha256'] and
                revision['host'] == 'social.datamancy.net' and
                'social.datamancy.net' in revision['dnsNames'] and
                all(host.endswith('.datamancy.net') and host.count('*') == 0 for host in revision['dnsNames']) and
                revision['leafDerSha256'] == tls['leafSha256'] == original['originalLeafSha256'] and
                revision['acmeDirectory'] == 'https://acme-v02.api.letsencrypt.org/directory' and
                revision['notBeforeEpochSeconds'] <= time.time() < revision['notAfterEpochSeconds'] and
                all(re.fullmatch(r'[a-f0-9]{64}', revision[key]) for key in
                    ('leafDerSha256', 'chainPemSha256', 'privateKeyPemSha256',
                     'publicTrustStoreSha256')),
                'COORD ACME_PUBLIC source/target certificate revision changed')
    native_record = json.loads(common.private(native['path'], 65536))
    common.need(all(native_record[key] == revision[key] for key in
                ('generation', 'bundleSha256', 'host', 'leafDerSha256', 'chainPemSha256',
                 'privateKeyPemSha256', 'dnsNames', 'notBeforeEpochSeconds',
                 'notAfterEpochSeconds', 'acmeDirectory', 'publicTrustStoreSha256')) and
                native_record['tlsObservedLeafDerSha256'] == revision['leafDerSha256'])
    if original['sourceGenerationId'] == generation:
        common.need(revision['origin'] == 'ACME_ISSUANCE' and
                    revision['sourceGeneration'] == generation and
                    revision['sourceRevisionSha256'] is None and
                    original['originalCertificateRevisionSha256'] == common.digest(record_bytes))
    else:
        source_bytes = common.private(context['originalCertificateRevisionFile'], 65536)
        source = json.loads(source_bytes)
        common.need(revision['origin'] == 'SEALED_RESTORE' and
                    revision['sourceGeneration'] == original['sourceGenerationId'] and
                    revision['sourceRevisionSha256'] == common.digest(source_bytes) ==
                       original['originalCertificateRevisionSha256'] and
                    all(revision[key] == source[key] for key in
                        ('host', 'leafDerSha256', 'chainPemSha256', 'privateKeyPemSha256',
                         'dnsNames', 'notBeforeEpochSeconds', 'notAfterEpochSeconds',
                         'acmeDirectory', 'publicTrustStoreSha256')),
                    'Recovered public original certificate was not adopted exactly')
    resolver = common.device(android, 'shell', 'getprop', 'net.dns1').decode().strip()
    common.need(ipaddress.ip_address(resolver).is_private and resolver != identity['caddyIp'])
    lookup = subprocess.run([android['adb'], '-s', android['serial'], 'shell', 'ping', '-c', '1', '-W', '1',
                             'social.datamancy.net'], capture_output=True, timeout=6)
    first = lookup.stdout.decode(errors='replace').splitlines()[:1]
    address = re.search(r'\(([0-9]{1,3}(?:\.[0-9]{1,3}){3})\)', first[0]) if first else None
    common.need(address is not None and address.group(1) == identity['caddyIp'],
                'Android original-host scoped DNS did not resolve audited Caddy /32')
    unknown = subprocess.run([android['adb'], '-s', android['serial'], 'shell', 'ping', '-c', '1', '-W', '1',
        'foreign-qualification.example.invalid'], capture_output=True, timeout=6,
        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    common.need(unknown.returncode != 0 and b'PING ' not in unknown.stdout and
                len(unknown.stdout) < 2048 and len(unknown.stderr) < 2048,
                'Android guest resolved an unapproved hostname outside its scoped DNS')
    payload = {'host': 'social.datamancy.net', 'port': 443,
               'leafSha256': tls['leafSha256'], 'address': identity['caddyIp']}
    child = subprocess.run(['/usr/bin/sudo', '-n', '/usr/bin/nsenter',
        '--target=' + str(identity['clientPid']), '--net', '--setuid=' + str(os.getuid()),
        '--setgid=' + str(os.getgid()), '/usr/bin/python3', str(SELF), '--child-public-tls'],
        input=json.dumps(payload).encode(), capture_output=True, timeout=30,
        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'})
    common.need(child.returncode == 0 and len(child.stdout) < 4096 and
                json.loads(child.stdout) == {'host': payload['host'], 'leafSha256': payload['leafSha256']},
                'Actual ordinary-WebPKI original social TLS refused')
    # Only the installed official app's actual authenticated UI below proves guest WebPKI.
    return common.digest(record_bytes)


def selected_guest_gate(request, original, identity):
    """Original private-Caddy guest; never relabel a removed ACME receipt as trust."""
    invocation = request['invocation']; context = request['context']
    raw = social.private('/case/qualification-guest-gate.json', 65536)
    gate = json.loads(raw)
    common.need(social.sha(raw) == os.environ.get('P0V3_QGUEST_GATE_SHA256') and
        set(gate) == {'invocationId', 'containerId', 'ownerBridgeSha256', 'generationId',
            'nativeContainerPid', 'nativeContainerNetnsInode', 'ownerEmulatorHostPid',
            'ownerEmulatorHostNetnsInode', 'originalHost', 'originalCaSha256',
            'originalLeafSha256', 'nftPolicySha256', 'nativeNftReadbackSha256',
            'guestTrustSha256'} and
        gate['invocationId'] == invocation['invocationId'] and
        gate['generationId'] == identity['sourceGenerationId'] and
        gate['containerId'] == identity['clientContainerId'] and
        gate['ownerEmulatorHostPid'] > 1 and
        gate['nativeContainerPid'] > 1 and
        gate['nativeContainerNetnsInode'] == gate['ownerEmulatorHostNetnsInode'] ==
            os.stat('/proc/self/ns/net').st_ino and
        gate['originalHost'] == 'social.datamancy.net' and
        gate['originalCaSha256'] == social.sha(social.private(context['caFile'],65536)) == context['caSha256'] and
        gate['originalLeafSha256'] == original['originalLeafSha256'] == context['sourceLeafSha256'] and
        all(re.fullmatch('[a-f0-9]{64}', gate[key]) for key in
            ('ownerBridgeSha256', 'nftPolicySha256', 'nativeNftReadbackSha256', 'guestTrustSha256')),
        'Android guest has no authenticated original-host private CA adoption/bridge')
    # The core must independently show the exact system-trusted guest CA and
    # one-use scoped DNS/nft; a host CA in QClient alone does not trust an APK.
    return social.sha(raw)


def authorize(android, username, password, root, phase):
    common.need(username in ('owner', 'reader'))
    # Journal before first OEM OAuth UI interaction; uncertain authorization is NOT retried.
    common.save(root / ('mastodon-' + username + '-android-login.intent.json'),
                {'phase': phase, 'serial': android['serial'], 'subject': username})
    if common.visible(android, 'Log in|Get started|Add account|Sign in'):
        common.tap(android, 'Log in', 'Get started', 'Add account', 'Sign in')
    common.need(common.visible(android, 'Instance|Server|Mastodon'), 'Official instance selector missing')
    if common.visible(android, 'Instance|Server'):
        common.tap(android, 'Instance', 'Server')
        common.type_public(android, 'social.datamancy.net')
        common.tap(android, 'Next', 'Continue', 'Log in')
    common.need(common.visible(android, 'Email|Username|Password'), 'Native Mastodon OAuth login missing')
    common.tap(android, 'Email', 'Username')
    common.type_public(android, username + '@localhost.invalid')
    common.tap(android, 'Password')
    common.type_secret(android, password)
    common.tap(android, 'Log in', 'Sign in')
    if common.visible(android, 'Authorize|Authorise|Allow'):
        common.tap(android, 'Authorize', 'Authorise', 'Allow')
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if common.visible(android, 'Home|Timeline|Profile|Explore'):
            break
        time.sleep(2)
    foreground(android)
    common.need(common.visible(android, 'Home|Timeline|Profile|Explore'),
                'Original official Mastodon Android account did not log in')
    common.tap(android, 'Profile', 'Account')
    common.need(common.visible(android, username), 'Original Mastodon account not shown in official app')


def open_original(android, oracle, should_see):
    # Deep link MUST be handled by this exact installed official app, never by a browser.
    url = 'https://social.datamancy.net/@owner/' + oracle['statusId']
    common.device(android, 'shell', 'am', 'start', '-a', 'android.intent.action.VIEW',
                  '-d', url, '-p', PACKAGE)
    foreground(android)
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        actual = common.visible(android, re.escape(oracle['statusText']))
        if actual == should_see:
            break
        time.sleep(2)
    common.need(common.visible(android, re.escape(oracle['statusText'])) == should_see,
                'Original private status UI visibility/denial changed')
    if should_see:
        common.need(common.visible(android, 'Photo|Image|Media|Attachment'),
                    'Original uploaded media not visible in official Android UI')
    else:
        common.need(common.visible(android, 'Not found|Unavailable|Private|Cannot view|Log in|Forbidden'),
                    'Reader was not explicitly denied the original private status')


def execute(request):
    common.need(request['schemaVersion'] == 1)
    invocation, context = request['invocation'], request['context']
    phase = invocation['binding']['phase']
    common.need(invocation['serviceId'] == 'mastodon' and invocation['surface'] == 'ANDROID' and
                invocation['journey'] == 'workflow' and invocation['variant'] in ('API34', 'API36') and
                phase in ('INSTALL', 'RESTORE') and
                set(invocation['requiredAssertions']) == ASSERTIONS | (RESTORE if phase == 'RESTORE' else set()) and
                request['url'] == 'https://social.datamancy.net/')
    root = Path(request['artifactDirectory'])
    common.need(root.is_absolute() and root.resolve() == root and root.is_dir() and
                root.stat().st_uid == __import__('os').getuid() and stat.S_IMODE(root.stat().st_mode) == 0o700)
    original = json.loads(social.private(context['originalSocialOracleFile']))
    if phase == 'INSTALL':
        prior = Path(context['sourceNativeOracleFile'])
        result = prior.parent / 'native-result.json'
        common.need(prior.name == 'oracle.json' and
            Path(context['sourceNativeObservationFile']) == result and
            common.digest(common.private(prior)) == context['sourceNativeOracleSha256'] and
            common.digest(common.private(result)) == context['sourceNativeObservationSha256'] and
            json.loads(common.private(prior)) == original,
            'Official Android requires original completed native oracle bytes')
        native_result = json.loads(common.private(result))
        common.need(native_result['schemaVersion'] == 2 and native_result['serviceId'] == 'mastodon' and
            native_result['surface'] == 'HEADLESS' and native_result['variant'] == 'NATIVE' and
            native_result['phase'] == 'INSTALL' and
            native_result['generationId'] == invocation['binding']['generationId'] and
            native_result['artifacts']['oracle.json'] == context['sourceNativeOracleSha256'] and
            native_result['assertions'] and
            all(value is True for value in native_result['assertions'].values()),
            'Official Android native predecessor did not pass')
    if phase == 'RESTORE':
        from a08_collaboration import startup
        startup(social.startup_request(request), original, {'mastodon-db-init', 'mastodon-db-migrate',
                'mastodon-fresh-users', 'mastodon-rss-feature', 'mastodon-db-finalize',
                'mastodon-bridge-journal-init'})
    common.need((request['sourceOracle'] is not None) == (phase == 'RESTORE') and
                (phase != 'RESTORE' or request['sourceOracle'] == original))
    identity = feature.observed(invocation, context, phase)
    common.need(original['sourceGenerationId'] == identity['sourceGenerationId'] if phase == 'INSTALL' else
                original['sourceGenerationId'] != identity['sourceGenerationId'])
    users = json.loads(social.private(context['mastodonUiUsersFile']))
    common.need(set(users) == {'owner', 'reader'} and all(re.fullmatch(r'[a-f0-9]{64}', user)
                for user in users.values()))
    android = context['android']
    common.need(android['packageName'] == PACKAGE)
    public_proof = selected_guest_gate(request, original, identity)
    official_apk = official(android, {'API34': '34', 'API36': '36'}[invocation['variant']], root)
    authorize(android, 'owner', users['owner'], root, phase)
    open_original(android, original, True)
    owner_png = root / 'mastodon-original-owner-android.png'
    owner_sha = common.screenshot(android, owner_png)
    # One installed official app switches its real account; no SDK-only peer.
    common.save(root / 'mastodon-android-account-switch.intent.json',
        {'serial': android['serial'], 'originalOwnerId': original['ownerId'],
         'readerId': original['readerId'], 'action': 'SWITCH_EXISTING_ACCOUNT_NO_PUBLICATION'})
    common.tap(android, 'Profile', 'Account')
    common.tap(android, 'Switch account', 'Log out', 'Add account')
    authorize(android, 'reader', users['reader'], root, phase)
    open_original(android, original, False)
    denied_png = root / 'mastodon-original-reader-denial-android.png'
    denied_sha = common.screenshot(android, denied_png)
    # Independent original token readback ties UI subject to the same sealed SQL identity.
    custody = json.loads(social.private(context['originalSocialCustodyFile']))
    for who in ('owner', 'reader'):
        status, body = feature.api(identity, context, 'GET', '/api/v1/accounts/verify_credentials', custody[who]['token'])
        common.need(status == 200 and json.loads(body)['id'] == original[who + 'Id'])
    evidence = root / 'mastodon-official-android.json'
    artifacts = {owner_png.name: owner_sha, denied_png.name: denied_sha,
                 'mastodon-android-launch.intent.json': social.sha(social.private(root / 'mastodon-android-launch.intent.json')),
                 evidence.name: common.save(evidence, {'officialInstalledApk': official_apk,
                     'ownerId': original['ownerId'],
                     'readerId': original['readerId'], 'statusId': original['statusId'],
                     'mediaSha256': original['mediaSha256'], 'publicAcmeRevisionSha256': public_proof})}
    for who in ('owner', 'reader'):
        marker = root / ('mastodon-' + who + '-android-login.intent.json')
        artifacts[marker.name] = common.digest(common.private(marker))
    marker = root / 'mastodon-android-account-switch.intent.json'
    artifacts[marker.name] = social.sha(social.private(marker))
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'assertions': {key: True for key in sorted(ASSERTIONS | (RESTORE if phase == 'RESTORE' else set()))},
            'artifacts': artifacts, 'oracle': original}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request'); parser.add_argument('--result')
    args = parser.parse_args()
    common.need(args.request is not None and args.result is not None)
    common.save(args.result, execute(json.loads(common.private(args.request))))


if __name__ == '__main__':
    main()

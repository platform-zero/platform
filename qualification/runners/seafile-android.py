#!/usr/bin/python3
"""Official Seafile Android UI: original library/file, two accounts and actual permission denial.

A34/A36 are separate emulators with independently pinned official package/CA/adoption inputs.
No APK install, device reset, global trust modification, URL-only or API-only success.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import xml.etree.ElementTree as ET

_spec = importlib.util.spec_from_file_location('a08_seafile_native', Path(__file__).with_name('seafile-native.py'))
_native = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_native)
_a08_spec = importlib.util.spec_from_file_location('a08_collaboration', Path(__file__).with_name('a08_collaboration.py'))
_a08 = importlib.util.module_from_spec(_a08_spec)
_a08_spec.loader.exec_module(_a08)
require, private_bytes, save = _native.require, _native.private_bytes, _native.save
PACKAGE = 'com.seafile.seadroid2'  # Existing official catalog, not a new signer claim.


def adb(context, *args, input_data=None):
    android = context['android']
    executable = Path(android['adb'])
    require(executable.is_absolute() and executable.is_file() and executable.resolve() == executable,
            'Unpinned Android tool')
    result = subprocess.run([str(executable), '-s', android['serial'], *args], input=input_data, text=True,
                            capture_output=True, timeout=60,
                            env={'PATH': '/usr/bin:/bin', 'HOME': '/home/gerald', 'LC_ALL': 'C'})
    require(result.returncode == 0 and len(result.stdout) <= 1048576 and len(result.stderr) <= 4096,
            'Official Android action refused or uncertain; do not replay')
    return result.stdout


def ui(context):
    name = '/sdcard/Download/p0v3-seafile-' + context['invocationId'] + '.xml'
    require(re.fullmatch(r'/sdcard/Download/p0v3-seafile-[a-zA-Z0-9-]{1,64}\.xml', name),
            'Unsafe private Android UI snapshot')
    adb(context, 'shell', 'uiautomator', 'dump', name)
    return list(ET.fromstring(adb(context, 'shell', 'cat', name)).iter('node'))


def label(node):
    return ' '.join(filter(None, (node.get('text', ''), node.get('content-desc', ''))))


def tap(context, pattern):
    matches = [node for node in ui(context) if node.get('package') == PACKAGE and
               re.search(pattern, label(node), re.I)]
    require(len(matches) == 1, 'Ambiguous or missing official Seafile UI control')
    bounds = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', matches[0].get('bounds', ''))
    require(bounds is not None, 'UI control has no device bounds')
    left, top, right, bottom = map(int, bounds.groups())
    require(0 <= left < right <= 1600 and 0 <= top < bottom <= 3400, 'UI outside emulator')
    adb(context, 'shell', 'input', 'tap', str((left + right) // 2), str((top + bottom) // 2))


def enter_hex(context, value):
    require(re.fullmatch(r'[a-f0-9]{64}', value), 'Expected protected original Seafile password')
    # Password remains on stdin, not adb argv, logs, screen dumps or result artifacts.
    script = '''IFS= read -r password || exit 1
[ "${#password}" -eq 64 ] || exit 1
while [ -n "$password" ]; do
    key=${password%${password#?}}; password=${password#?}
    case "$key" in a|b|c|d|e|f) code=KEYCODE_$(printf %s "$key" | tr a-f A-F);;
        0|1|2|3|4|5|6|7|8|9) code=KEYCODE_$key;; *) exit 1;; esac
    input keyevent "$code" || exit 1
done'''
    adb(context, 'shell', 'sh', '-c', script, input_data=value + '\n')


def onboard(context, username, password, origin):
    # Actual Seadroid account controls. An imported, already authenticated owner
    # can be reused: do not demand a second device enrollment or offline login.
    # The original library/bytes and authorization denial are checked below.
    require(re.fullmatch(r'(?:owner|outsider)@localhost\.invalid', username) and
            origin == 'https://files.datamancy.net/', 'Foreign Seadroid owner or endpoint')
    if not any(username in label(node) for node in app_ui(context)):
        tap(context, r'^(?:add account|add server|accounts|switch account)$')
        if any(username in label(node) for node in app_ui(context)):
            # An inherited authenticated account is selected; no new enrollment.
            tap(context, '^' + re.escape(username) + '$')
        else:
            tap(context, r'^(?:add account|add server|connect to server)$')
            require(any(re.search(r'server|URL', label(node), re.I) for node in app_ui(context)),
                    'Official Seafile server form not visible')
            tap(context, r'^(?:server|server URL|URL)$')
            adb(context, 'shell', 'input', 'text', origin.rstrip('/'))  # Approved literal, not a secret.
            tap(context, r'^(?:email|username|account)$')
            adb(context, 'shell', 'input', 'text', username)
            tap(context, r'^password$')
            enter_hex(context, password)
            tap(context, r'^(?:login|sign in|connect|save)$')
    require(any(username in label(node) for node in app_ui(context)),
            'Official Seadroid app did not display the original authenticated account')


def app_ui(context):
    nodes = [node for node in ui(context) if node.get('package') == PACKAGE]
    require(nodes, 'Official Seadroid UI is not in the foreground')
    return nodes


def open_original(context, oracle):
    _native.validate_oracle(oracle)
    tap(context, '^' + re.escape(oracle['filename'][:-4]) + '$')
    listing = '\n'.join(label(node) for node in app_ui(context))
    require(oracle['filename'] in listing and oracle['conflictName'] in listing,
            'Official Seadroid listing omitted either of the two native conflict revisions')
    tap(context, '^' + re.escape(oracle['filename']) + '$')
    opened = app_ui(context)
    require(any(oracle['filename'] in label(node) for node in opened) and
            any(re.search(r'^(?:download|save|export|open|offline)$', label(node), re.I)
                for node in opened),
            'Official Seadroid did not open the original file and its native file controls')
    return True


def guest_admission(context, invocation, artifact_directory):
    # The existing QClient/C1 owner audit binds the running guest to this
    # invocation. No separate invented device-account revision is necessary:
    # original app identity and native server permissions are read below.
    require(artifact_directory == '/case', 'Original Seafile guest is not case-local')
    gate = _a08.read_json(Path('/case/qualification-guest-gate.json'), 65536)
    trust = _a08.read_json(Path('/case/qualification-guest-trust-gate.json'), 65536)
    require(set(gate) == {'invocationId', 'containerId', 'ownerBridgeSha256'} and
            gate['invocationId'] == invocation['invocationId'] and
            all(isinstance(gate[field], str) and re.fullmatch(r'[a-f0-9]{64}', gate[field])
                for field in ('containerId', 'ownerBridgeSha256')) and
            set(trust) == {'invocationId', 'generationId', 'caSha256', 'ownerBridgeSha256',
                           'ownerAdoptionSha256'} and
            trust['invocationId'] == invocation['invocationId'] and
            trust['generationId'] == invocation['binding']['generationId'] and
            trust['ownerBridgeSha256'] == gate['ownerBridgeSha256'] and
            trust['caSha256'] == context.get('caSha256') and
            all(isinstance(trust[field], str) and re.fullmatch(r'[a-f0-9]{64}', trust[field])
                for field in ('caSha256', 'ownerAdoptionSha256')),
            'Original Seafile Android guest lacks native CA/bridge owner admission')


def execute(request):
    require(request.get('schemaVersion') == 1, 'Unknown Seafile Android invocation schema')
    invocation = request['invocation']; phase = invocation['binding']['phase']
    require(invocation['serviceId'] == 'seafile' and invocation['surface'] == 'ANDROID' and
            invocation['variant'] in ('API34', 'API36') and phase in ('INSTALL', 'RESTORE'), 'Foreign Android journey')
    context = dict(request['context'], invocationId=invocation['invocationId'])
    android = context['android']
    require(android['packageName'] == PACKAGE and android['api'] == int(invocation['variant'][3:]) and
            context['origin'] == request['url'] == 'https://files.datamancy.net/' and
            not {'deviceAccountRevisionProofSha256', 'sourceAccountRevisionProofSha256'} & set(context),
            'Official package/API/origin changed or unissued device revision was declared')
    if phase == 'RESTORE':
        oracle = request['sourceOracle']
        _native.validate_oracle(oracle)
        receipt = _a08.startup(request, oracle, {'seafile-schema-init', 'seafile-users-init'})
        require(receipt['isolationProofSha256'] == context['targetIsolationProofSha256'],
                'Foreign isolated Seafile restore')
    else:
        require(request['sourceOracle'] is None and 'sourceNativeOracle' not in context,
                'Original Android oracle must come from a completed native case')
        source_file = Path(context['sourceNativeOracleFile'])
        result_file = Path(context['sourceNativeObservationFile'])
        require(source_file.name == 'oracle.json' and
                result_file == source_file.parent / 'native-result.json' and
                _a08.sha(_a08.private(source_file)) == context['sourceNativeOracleSha256'] and
                _a08.sha(_a08.private(result_file)) == context['sourceNativeObservationSha256'],
                'Original native Seafile source files are not predecessor-bound')
        native = _a08.read_json(result_file)
        require(native['schemaVersion'] == 2 and native['serviceId'] == 'seafile' and
                native['variant'] == 'NATIVE' and native['phase'] == 'INSTALL' and
                native['generationId'] == invocation['binding']['generationId'] and
                native['artifacts']['oracle.json'] == context['sourceNativeOracleSha256'] and
                native['assertions'] and all(value is True for value in native['assertions'].values()),
                'Original Seafile Android case lacks an actual successful native source')
        oracle = _a08.read_json(source_file)
        _native.validate_oracle(oracle)
    credentials = json.loads(private_bytes(context['credentialsFile']))
    native_accounts = _native.read_json(context['nativeCredentialsFile'])
    require(set(credentials) == {'owner', 'outsider'} and
            all(set(value) == {'username', 'password'} for value in credentials.values()) and
            set(native_accounts) == {'owner', 'reader', 'outsider'} and
            all(set(value) == {'username', 'password'} for value in native_accounts.values()) and
            all(credentials[role]['username'] == native_accounts[role]['username'] and
                credentials[role]['password'] == native_accounts[role]['password']
                for role in credentials),
            'Android device owners or outsiders do not match protected original source principals')
    guest_admission(context, invocation, request['artifactDirectory'])  # BEFORE ANY ADB.
    require(adb(context, 'shell', 'getprop', 'ro.build.version.sdk').strip() == invocation['variant'][3:],
            'Emulator API changed')
    require(adb(context, 'shell', 'pm', 'path', PACKAGE).strip().startswith('package:'),
            'Catalog-pinned official Seafile client not installed')
    root = Path(request['artifactDirectory'])
    require(root.is_absolute() and root.resolve() == root and root.stat().st_uid == os.getuid() and
            stat.S_IMODE(root.stat().st_mode) == 0o700, 'Unowned Android evidence directory')
    save(root / 'seafile-device-owner-intent.json', {'phase': phase,
        'invocationId': invocation['invocationId'], 'username': credentials['owner']['username'],
        'repository': oracle['repository']})
    adb(context, 'shell', 'monkey', '-p', PACKAGE, '-c', 'android.intent.category.LAUNCHER', '1')
    onboard(context, **credentials['owner'], origin=context['origin'])
    require(open_original(context, oracle), 'Original Seafile Android file missing')
    # API byte readback is an additional independent oracle, NEVER a replacement for the above UI.
    client = _native.Client(context['origin'], context['caFile'], phase=phase,
                            scope=context)
    client.login(native_accounts)
    original = client.download(oracle['repository'], oracle['filename'])
    require(hashlib.sha256(original).hexdigest() == oracle['sha256'] and
            len(original) == oracle['bytes'], 'Original UI file disagrees with the native source bytes')
    save(root / 'seafile-device-outsider-intent.json', {'phase': phase,
        'invocationId': invocation['invocationId'], 'username': credentials['outsider']['username'],
        'repository': oracle['repository']})
    tap(context, r'^(?:switch account|accounts|account)$')
    onboard(context, **credentials['outsider'], origin=context['origin'])
    require(not any(oracle['filename'] in label(node) or
                    oracle['conflictName'] in label(node) for node in app_ui(context)) and
            client.denied(oracle['repository'], oracle['filename'], 'outsider') and
            client.denied(oracle['repository'], oracle['conflictName'], 'outsider') and
            client.denied(oracle['repository'], oracle['filename'], 'reader'),
            'Foreign Android principal obtained original library access')
    assertions = {'client-login': True, 'client-workflow': True, 'client-authorization-denial': True}
    if phase == 'RESTORE':
        assertions.update({'source-oracle-readback': True, 'restore-isolation': True,
                           'bootstrap-not-replayed': True})
    required = set(invocation['requiredAssertions'])
    require(required == set(assertions) and all(assertions.values()), 'Required native Android semantics incomplete')
    proof = {'sourceRepository': oracle['repository'], 'sourceFile': oracle['filename'],
             'sourceSha256': oracle['sha256'], 'packageName': PACKAGE, 'api': android['api'], 'phase': phase}
    sha = save(root / 'seafile-android-proof.json', proof)
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'assertions': assertions,
            'oracle': oracle, 'artifacts': {'seafile-android-proof.json': sha}}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    try:
        save(args.result, execute(json.loads(private_bytes(args.request))))
    except Exception:
        raise SystemExit('Official Seafile Android journey failed or is uncertain; preserve source/device state') from None


if __name__ == '__main__':
    main()

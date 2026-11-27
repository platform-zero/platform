#!/usr/bin/python3
"""Official Donetick API34/API36 app UI; unverified APK signer refuses before adb.

Never claim an Android workflow from API calls. Native device UI creates one original chore
only on INSTALL; RESTORE reads the original chore through the official installed app.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET
from a09_business import assert_case, decode, original_bridge, private, require, save, sealed_account

HOST = 'https://donetick.datamancy.net/'
NATIVE = {'client-login', 'client-workflow', 'client-authorization-denial'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}


def pinned_client(request):
    # Catalog is qualified-runner source pinned along with this adapter. An upstream
    # candidate URL is NOT an independently verified signer or permission to install.
    catalog = decode((Path(__file__).resolve().parents[1] / 'cases/android-apps.json').read_bytes())
    entries = [app for app in catalog['apps'] if 'donetick' in app['serviceIds']]
    require(len(entries) == 1, 'Official Donetick APK/signing pin unavailable; no Android action authorized')
    app = entries[0]
    require(all(isinstance(app.get(k), str) and re.fullmatch(r'[a-f0-9]{64}', app[k]) for k in
                ('sha256', 'signerSha256')) and
            re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_.]{4,150}', app['packageName']) and
            request['context']['android']['packageName'] == app['packageName'] and
            request['context']['android']['apkSha256'] == app['sha256'] and
            request['context']['android']['signerSha256'] == app['signerSha256'],
            'official installed Donetick client or signing provenance changed')
    return app


def adb(context, *args, secret_input=None):
    android = context['android']; serial = android['serial']
    require(re.fullmatch(r'[a-zA-Z0-9_.:-]{4,80}', serial), 'foreign emulator serial')
    invocation = [android['adb'], '-s', serial, *args]
    result = subprocess.run(invocation, input=secret_input, text=True, capture_output=True, timeout=50,
                            env={'PATH': '/usr/bin:/bin', 'HOME': '/home/gerald', 'LC_ALL': 'C'})
    require(result.returncode == 0 and len(result.stdout) < 1024 * 1024 and len(result.stderr) < 4096,
            'official Donetick UI action uncertain; do not replay')
    return result.stdout


def ui(context):
    destination = '/sdcard/Download/p0v3-donetick-ui.xml'
    adb(context, 'shell', 'uiautomator', 'dump', destination)
    document = ET.fromstring(adb(context, 'shell', 'cat', destination))
    return list(document.iter('node'))


def label(node):
    return (node.attrib.get('text', '') + ' ' + node.attrib.get('content-desc', '')).strip()


def visible(context, pattern):
    return [node for node in ui(context) if re.search(pattern, label(node), re.I)]


def tap(context, pattern):
    found = visible(context, pattern)
    require(len(found) == 1, 'missing/ambiguous official Donetick UI control')
    match = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', found[0].attrib.get('bounds', ''))
    require(match is not None, 'missing Android UI bounds')
    x1, y1, x2, y2 = map(int, match.groups())
    require(0 <= x1 < x2 <= 1440 and 0 <= y1 < y2 <= 3200, 'Android UI control outside screen')
    adb(context, 'shell', 'input', 'tap', str((x1 + x2) // 2), str((y1 + y2) // 2))


def enter_ascii(context, value):
    require(re.fullmatch(r'[a-zA-Z0-9@._:/%-]{1,160}', value) and
            '%' not in value.replace('%s', ''), 'unsafe emulator UI input')
    adb(context, 'shell', 'input', 'text', value)


def enter_password(context, password):
    # Full password crosses adb stdin, never host/device process argv or published receipt.
    require(re.fullmatch(r'[a-f0-9]{64}', password), 'unsealed Android account password')
    script = '''
        IFS= read -r secret || exit 1
        [ "${#secret}" -eq 64 ] || exit 1
        while [ -n "$secret" ]; do
            digit=${secret%${secret#?}}; secret=${secret#?}
            case "$digit" in
              a) key=KEYCODE_A;; b) key=KEYCODE_B;; c) key=KEYCODE_C;;
              d) key=KEYCODE_D;; e) key=KEYCODE_E;; f) key=KEYCODE_F;;
              0) key=KEYCODE_0;; 1) key=KEYCODE_1;; 2) key=KEYCODE_2;;
              3) key=KEYCODE_3;; 4) key=KEYCODE_4;; 5) key=KEYCODE_5;;
              6) key=KEYCODE_6;; 7) key=KEYCODE_7;; 8) key=KEYCODE_8;;
              9) key=KEYCODE_9;; *) exit 1;; esac
            input keyevent "$key" || exit 1
        done
    '''
    output = adb(context, 'shell', 'sh', '-c', script, secret_input=password + '\n')
    require(not output, 'Android account input unexpectedly echoed a secret')


def login(context, app, identity):
    adb(context, 'shell', 'monkey', '-p', app['packageName'], '-c', 'android.intent.category.LAUNCHER', '1')
    if visible(context, r'^log\s*in$|^sign\s*in$'):
        if visible(context, r'^server$|^server url$'):
            tap(context, r'^server$|^server url$'); enter_ascii(context, HOST.rstrip('/'))
        tap(context, r'^email$|^username$'); enter_ascii(context, identity['username'])
        tap(context, r'^password$'); enter_password(context, identity['password'])
        tap(context, r'^log\s*in$|^sign\s*in$')
    require(visible(context, r'^chores$|^my chores$') and
            not visible(context, r'^log\s*in$|^sign\s*in$'),
            'original Donetick account never reached official chore list')


def oracle_check(oracle):
    require(isinstance(oracle, dict) and set(oracle) == {'choreName', 'choreId', 'owner'} and
            re.fullmatch(r'Original chore [a-f0-9]{24}', oracle['choreName']) and
            isinstance(oracle['choreId'], int) and oracle['choreId'] > 0 and
            re.fullmatch(r'[a-z][a-z0-9_.-]{2,45}', oracle['owner']), 'foreign original Android chore')


def execute(request):
    invocation = request['invocation']; phase = invocation['binding']['phase']
    phase, required = assert_case(request, 'donetick', 'ANDROID', {'API34', 'API36'}, NATIVE)
    require(request['url'] == HOST, 'foreign Donetick official Android hostname')
    app = pinned_client(request)  # no adb/installation unless real official APK signer and hash were pinned
    ctx = request['context']
    require(ctx['origin'] == HOST and re.fullmatch(r'emulator-\d+', ctx['android']['serial']),
            'wrong original host or foreign Android serial')
    if phase == 'RESTORE':
        oracle = request['sourceOracle']; oracle_check(oracle)
        address = original_bridge(ctx, 'donetick.datamancy.net')
        scoped = ctx['android']['scopedBridge']
        require(scoped['originalHost'] == 'donetick.datamancy.net' and
                scoped['address'] == address and scoped['port'] == 443 and
                all(re.fullmatch(r'[a-f0-9]{64}', scoped[k]) for k in
                    ('dnsIsolationProofSha256', 'caAdoptionProofSha256')) and
                scoped['dnsIsolationProofSha256'] != scoped['caAdoptionProofSha256'],
                'emulator-scoped DNS/CA adoption missing')
    else:
        require(request['sourceOracle'] is None and 'bridge' not in ctx and
                'scopedBridge' not in ctx['android'], 'install inherited foreign bridge or Android chore')
    require(adb(ctx, 'shell', 'getprop', 'ro.build.version.sdk').strip() == invocation['variant'][3:] and
            adb(ctx, 'shell', 'getprop', 'ro.kernel.qemu').strip() == '1',
            'official Android UI did not use pinned API34/API36 emulator')
    if phase == 'INSTALL':
        import secrets
        oracle = {'owner': '', 'choreName': 'Original chore ' + secrets.token_hex(12), 'choreId': 0}
    owner = sealed_account(ctx, 'ownerCredentialFile')
    app_nonmember = sealed_account(ctx, 'appNonMemberCredentialFile')
    require(owner['username'] == 'owner' and app_nonmember['username'] == 'app-nonmember' and
            owner['password'] != app_nonmember['password'],
            'Android circle denial requires its own GROUP-authorized app non-member')
    if phase == 'INSTALL':
        oracle['owner'] = owner['username']
    require(oracle['owner'] == owner['username'], 'restored Android identity changed')
    login(ctx, app, owner)
    if phase == 'INSTALL':
        tap(ctx, r'^add chore$|^new chore$')
        tap(ctx, r'^name$|^chore name$'); enter_ascii(ctx, oracle['choreName'].replace(' ', '%s'))
        save(Path(request['artifactDirectory']) / 'donetick-android-intent.json',
             {'originalName': oracle['choreName'], 'owner': oracle['owner']})
        tap(ctx, r'^save$|^create chore$')
    require(visible(ctx, re.escape(oracle['choreName'])), 'original chore absent from official Android UI')
    tap(ctx, re.escape(oracle['choreName']))
    ids = [re.fullmatch(r'(?:Chore ID|ID):?\s*#?(\d+)', label(node), re.I) for node in ui(ctx)]
    ids = [int(match.group(1)) for match in ids if match is not None]
    require(len(ids) == 1 and ids[0] > 0, 'official UI did not expose original chore identity')
    if phase == 'INSTALL':
        oracle['choreId'] = ids[0]
    oracle_check(oracle)
    require(ids[0] == oracle['choreId'], 'restored Android UI presented a different original chore')
    # The gateway-denied third actor cannot log into this app. The independent
    # GROUP-authorized app non-member must instead be denied this circle's chore.
    tap(ctx, r'^account$|^profile$|^settings$')
    tap(ctx, r'^log\s*out$|^sign\s*out$')
    require(visible(ctx, r'^log\s*in$|^sign\s*in$'), 'official Android logout not confirmed')
    adb(ctx, 'shell', 'am', 'force-stop', app['packageName'])
    login(ctx, app, app_nonmember)
    require(not visible(ctx, re.escape(oracle['choreName'])),
            'GROUP-authorized app non-member gained original private Android chore')
    proof = save(Path(request['artifactDirectory']) / 'donetick-android-proof.json',
                 {'originalName': oracle['choreName'], 'originalId': oracle['choreId'],
                  'phase': phase, 'api': invocation['variant']})
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': {name: True for name in sorted(required)},
            'artifacts': {'donetick-android-proof.json': proof}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--request', required=True); parser.add_argument('--result', required=True)
    args = parser.parse_args()
    try:
        save(args.result, execute(decode(private(args.request))))
    except Exception:
        raise SystemExit('Donetick official Android prerequisite/UI uncertain; no replay') from None


if __name__ == '__main__':
    main()

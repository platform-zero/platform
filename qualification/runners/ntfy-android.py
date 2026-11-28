#!/usr/bin/python3
"""Official r10 ntfy Android UI with inherited original owner grant on private TLS."""
if not __debug__:
    raise SystemExit('Optimized Python refused before effects')
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import time
import xml.etree.ElementTree as ET
import a08_collaboration as proofs
import mail_social_qualified as common
# Import only the owned native source; no historical provider backend.
_source = importlib.util.spec_from_file_location('ntfy_original_native', Path(__file__).with_name('ntfy-native.py'))
ntfy = importlib.util.module_from_spec(_source)
_source.loader.exec_module(ntfy)

PACKAGE = 'io.heckel.ntfy'
APK = '8a1075c0963caa1e0dc404996531bc641cb2b982f92a4bc692d4999f9eb53f39'
SIGNER = '6e145d7ae685eff75468e5067e03a6c3645453343e4e181dac8b6b17ff67489d'
ASSERTIONS = {'client-login', 'client-workflow', 'client-authorization-denial'}
RESTORE = {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}


def foreground(android):
    current = common.device(android, 'shell', 'dumpsys', 'activity', 'activities').decode(errors='replace')
    ntfy.need(re.search(r'(?:topResumedActivity|mResumedActivity).*io\.heckel\.ntfy', current),
              'Observed UI is not the installed official ntfy app')


def nodes(android):
    # Never leave an account/settings tree in shared Downloads. Send only a
    # fixed script on stdin to the admitted shell; no shell interpolation of UI data.
    data = common.device(android, 'shell', '-T', 'sh', input_data=b'''set -eu
umask 077
d=$(mktemp -d /data/local/tmp/ntfy-ui.XXXXXXXX) || exit 1
trap 'rm -f "$d/tree"; rmdir "$d"' EXIT
uiautomator dump "$d/tree" >/dev/null 2>&1
[ -s "$d/tree" ] && [ "$(wc -c < "$d/tree")" -lt 1048576 ] || exit 1
cat "$d/tree"
''')
    ntfy.need(0 < len(data) < 1048576 and b'<!' not in data)
    tree = ET.fromstring(data)
    ntfy.need(tree.tag == 'hierarchy', 'Unexpected Android UI hierarchy')
    return [n for n in tree.iter('node') if n.get('package') == PACKAGE and n.get('visible-to-user') != 'false']


def label(node):
    return ' '.join(filter(None, (node.get('text', '').strip(), node.get('content-desc', '').strip())))


def visible(android, pattern):
    return any(re.search(pattern, label(n), re.I) for n in nodes(android))


def tap(android, pattern):
    found = [n for n in nodes(android) if n.get('enabled') != 'false' and re.search(pattern, label(n), re.I)]
    ntfy.need(len(found) == 1, 'Official ntfy UI control missing or ambiguous')
    tap_node(android, found[0])


def tap_node(android, node):
    ntfy.need(node.get('package') == PACKAGE and node.get('enabled') != 'false' and
              node.get('visible-to-user') != 'false')
    bounds = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', node.get('bounds', ''))
    ntfy.need(bounds is not None)
    x1, y1, x2, y2 = map(int, bounds.groups())
    ntfy.need(0 <= x1 < x2 <= 1440 and 0 <= y1 < y2 <= 3200)
    common.device(android, 'shell', 'input', 'tap', str((x1+x2)//2), str((y1+y2)//2))


def secret(android, value):
    # Never put original credential bytes into argv, shell history, file or result.
    ntfy.need(re.fullmatch('[a-f0-9]{64}', value))
    script = '''IFS= read -r secret || exit 1
[ "${#secret}" -eq 64 ] || exit 1
while [ -n "$secret" ]; do
 c=${secret%${secret#?}}; secret=${secret#?}
 case "$c" in
 a) key=A;; b) key=B;; c) key=C;; d) key=D;; e) key=E;; f) key=F;;
 [0-9]) key=$c;; *) exit 1;; esac
 input keyevent KEYCODE_$key || exit 1
done'''
    common.device(android, 'shell', 'sh', '-c', script, input_data=(value + '\n').encode(), timeout=120)


def onboard(android, password, root, phase):
    if visible(android, 'ntfy-owner'):
        return
    common.save(root / ('ntfy-' + phase.lower() + '-account.intent.json'),
                {'principal': 'ntfy-owner', 'originalHost': ntfy.NATIVE, 'operation': 'OFFICIAL_APP_LOGIN'})
    if visible(android, 'Open navigation drawer'):
        tap(android, 'Open navigation drawer')
    tap(android, '^Settings$'); tap(android, '^Accounts$'); tap(android, '^Add account$|^Add user$')
    ntfy.need(visible(android, 'Username') and visible(android, 'Password'))
    tap(android, '^Server$|^Service URL$')
    common.device(android, 'shell', 'input', 'text', 'https://' + ntfy.NATIVE)
    tap(android, '^Username$'); common.device(android, 'shell', 'input', 'text', 'ntfy-owner')
    tap(android, '^Password$'); secret(android, password)
    tap(android, '^Save$|^Add account$')
    ntfy.need(visible(android, 'ntfy-owner'), 'Official app did not acknowledge original owner account')
    common.device(android, 'shell', 'input', 'keyevent', 'KEYCODE_BACK')
    common.device(android, 'shell', 'input', 'keyevent', 'KEYCODE_BACK')


def control(screen, rid, **attrs):
    hits = [n for n in screen if n.get('package') == PACKAGE and n.get('resource-id') == PACKAGE + ':id/' + rid and
            n.get('enabled') == 'true' and n.get('visible-to-user') != 'false' and
            all(n.get(key) == value for key, value in attrs.items())]
    ntfy.need(len(hits) == 1, 'Exact official subscription control absent or ambiguous')
    return hits[0]


def subscription_form(android, topic):
    """Admit the original pinned app form and both public input values before the one submit."""
    ntfy.need(re.fullmatch(r'p0-owner-[a-f0-9]{24}', topic), 'Not the original owner topic')
    origin = 'https://' + ntfy.NATIVE
    tap_node(android, control(nodes(android), 'fab', **{'content-desc': 'Add subscription'}))
    check = 'add_dialog_subscribe_use_another_server_checkbox'
    widget = {'text': 'Use another server', 'class': 'android.widget.CheckBox'}
    tap_node(android, control(nodes(android), check, checked='false', **widget))
    screen = nodes(android)
    control(screen, check, checked='true', **widget)
    fields = [('add_dialog_subscribe_topic_text', 'android.widget.EditText', topic),
              ('add_dialog_subscribe_base_url_text', 'android.widget.AutoCompleteTextView', origin)]
    for rid, cls, value in fields:
        tap_node(android, control(screen, rid, **{'class': cls}))
        common.device(android, 'shell', 'input', 'keycombination', 'KEYCODE_CTRL_LEFT', 'KEYCODE_A')
        common.device(android, 'shell', 'input', 'text', value)
        screen = nodes(android)
    # Verify BOTH fields on the same final tree: do not submit a previous or public server URL.
    for rid, cls, value in fields:
        control(screen, rid, text=value, **{'class': cls})
    control(screen, check, checked='true', **widget)
    return control(screen, 'add_dialog_action_button', text='SUBSCRIBE', **{'class': 'android.widget.Button'})


def subscribed(screen, topic):
    # Seeing our own input text or a server challenge is not a subscription.
    dialog = PACKAGE + ':id/add_dialog_'
    return (not any(n.get('resource-id', '').startswith(dialog) for n in screen) and
            any(n.get('package') == PACKAGE and n.get('class') == 'android.widget.TextView' and
                n.get('text') == topic for n in screen))


def subscribe(android, topic, root, phase):
    ntfy.need(phase in {'INSTALL', 'RESTORE'} and re.fullmatch(r'p0-owner-[a-f0-9]{24}', topic))
    common.save(root / ('ntfy-' + phase.lower() + '-subscribe.intent.json'),
                {'topic': topic, 'originalHost': ntfy.NATIVE, 'operation': 'OFFICIAL_APP_SUBSCRIBE'})
    tap_node(android, subscription_form(android, topic))
    for _ in range(3):
        if subscribed(nodes(android), topic):
            return
    ntfy.need(False, 'Official app did not acknowledge subscription; do not resubmit')


def guest_gate(request):
    raw = ntfy.private('/case/qualification-guest-gate.json')
    gate = json.loads(raw); context = request['context']; invocation = request['invocation']
    ntfy.need(ntfy.digest(raw) == os.environ.get('P0V3_QGUEST_GATE_SHA256') and
              gate['invocationId'] == invocation['invocationId'] and
              gate['generationId'] == invocation['binding']['generationId'] and
              gate['originalHost'] == ntfy.NATIVE and
              gate['originalCaSha256'] == context['ntfyCaSha256'] and
              gate['originalLeafSha256'] == context['ntfyLeafSha256'] and
              all(ntfy.HASH.fullmatch(gate[key]) for key in
                  ('guestTrustSha256', 'nftPolicySha256', 'nativeNftReadbackSha256')),
              'Guest has no selected-host CA/DNS/native-readback adoption')
    return ntfy.digest(raw)


def execute(request):
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    root = Path(request['artifactDirectory'])
    required = ASSERTIONS | (RESTORE if phase == 'RESTORE' else set())
    ntfy.need(invocation['serviceId'] == 'ntfy' and invocation['surface'] == 'ANDROID' and
              invocation['variant'] in ('API34', 'API36') and invocation['journey'] == 'workflow' and
              request['url'] == 'https://' + ntfy.NATIVE + '/' and
              set(invocation['requiredAssertions']) == required and root.is_dir())
    manifest = json.loads(ntfy.private(context['manifest']['path'], 4194304))
    grants, ca = ntfy.binding(request, manifest, ntfy.NATIVE)
    client = ntfy.Client(context, ntfy.NATIVE, ca, phase)
    gate_sha = guest_gate(request)
    android = context['android']
    ntfy.need(android['packageName'] == PACKAGE and re.fullmatch(r'emulator-\d+', android['serial']) and
              common.device(android, 'shell', 'getprop', 'ro.build.version.sdk').decode().strip() ==
              invocation['variant'][3:] and
              common.device(android, 'shell', 'getprop', 'ro.kernel.qemu').decode().strip() == '1')
    if phase == 'RESTORE':
        ntfy.oracle_input(request['sourceOracle'], context, phase, invocation['surface'],
                          invocation['binding']['generationId'])
        proofs.startup(ntfy.startup_request(request), request['sourceOracle'], set())
    common.installed_official(android, root, PACKAGE, APK, SIGNER)
    common.device(android, 'shell', 'monkey', '-p', PACKAGE, '-c', 'android.intent.category.LAUNCHER', '1')
    foreground(android)
    ntfy.need(visible(android, 'Add subscription|Subscribed topics|ntfy-owner'))
    onboard(android, grants['ownerPassword'], root, phase)
    if phase == 'INSTALL':
        ntfy.need(request['sourceOracle'] is None)
        topic = 'p0-owner-' + ntfy.digest(invocation['invocationId'].encode())[:24]
        body = 'p0v3 original Android notification ' + invocation['invocationId']
        subscribe(android, topic, root, phase)
        ntfy.intent(root, phase, invocation['invocationId'], topic, body.encode())
        status, payload = client.call('POST', '/' + topic, grants['ownerToken'], body.encode())
        ntfy.need(status == 200 and len(payload) <= 4096, 'Original official-app notification uncertain')
        event = json.loads(payload)
        ntfy.need(event['topic'] == topic and event['message'] == body and
                  re.fullmatch(r'[A-Za-z0-9]{1,64}', event['id']) and
                  type(event['expires']) is int and event['expires'] > time.time() + 3600)
        oracle = {'topic': topic, 'message': body, 'eventId': event['id'], 'expires': event['expires'],
                  'originalGenerationId': invocation['binding']['generationId'],
                  'originalNtfyGrantSha256': context['ntfyOriginalGrantSha256'],
                  'originalNtfyConfigSha256': context['ntfySealedConfigSha256']}
    else:
        oracle = request['sourceOracle']
        ntfy.need(set(oracle) == {'topic', 'message', 'eventId', 'expires', 'originalGenerationId',
                                  'originalNtfyGrantSha256', 'originalNtfyConfigSha256'} and
                  oracle['originalGenerationId'] != invocation['binding']['generationId'] and
                  oracle['originalNtfyGrantSha256'] == context['ntfyOriginalGrantSha256'] and
                  oracle['originalNtfyConfigSha256'] == context['ntfySealedConfigSha256'])
        ntfy.oracle_input(oracle, context, phase, invocation['surface'],
                          invocation['binding']['generationId'])
        subscribe(android, oracle['topic'], root, phase)
    ntfy.oracle_input(oracle, context, phase, invocation['surface'],
                      invocation['binding']['generationId'])
    ntfy.need(type(oracle['expires']) is int and oracle['expires'] > time.time())
    ntfy.message(client, oracle['topic'], grants['ownerToken'], oracle['eventId'], oracle['message'], oracle['expires'])
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and not visible(android, re.escape(oracle['message'])):
        time.sleep(1)
    ntfy.need(visible(android, re.escape(oracle['message'])), 'Original event absent from installed official UI')
    # Authenticated SSO outsider is denied the app's original owner event;
    # the official owner's own grant cannot read the publisher topic.
    ntfy.authenticated_denial(client, oracle['topic'], grants['ssoToken'])
    ntfy.authenticated_denial(client, 'webservices-alerts', grants['ownerToken'])
    foreground(android)
    image = common.device(android, 'exec-out', 'screencap', '-p')
    ntfy.need(len(image) <= 4194304)
    proof = {'eventId': oracle['eventId'], 'topic': oracle['topic'], 'guestGateSha256': gate_sha,
             'originalNtfyGrantSha256': context['ntfyOriginalGrantSha256']}
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'],
            'assertions': {key: True for key in sorted(required)}, 'oracle': oracle,
            'artifacts': {'ntfy-android-ui.png': common.save(root / 'ntfy-android-ui.png', image),
                          'ntfy-android-readback.json': common.save(root / 'ntfy-android-readback.json', proof)}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    try:
        common.save(args.result, execute(json.loads(ntfy.private(args.request, 1048576))))
    except Exception as exc:
        print('Selected r10 ntfy official app refused: ' + type(exc).__name__, file=sys.stderr)
        raise SystemExit(1)

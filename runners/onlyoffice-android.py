#!/usr/bin/python3
"""Official ONLYOFFICE Documents Android UI against original Seafile shared DOCX.

Core acquired the publisher's ARM-labeled APK and verified its observed signature;
its ABI/guest compatibility and UI journey remain untested. Mobile Seafile uses
Seadroid Shared Folder + Android Open with, NOT an ONLYOFFICE Seafile cloud login.
Both installed app identities, candidate trust, original browser source and held
RESTORE remain mandatory. No APK acquisition or device effect occurs at import.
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

_spec = importlib.util.spec_from_file_location('a08_seafile_android', Path(__file__).with_name('seafile-android.py'))
_device = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_device)
require, adb, ui = _device.require, _device.adb, _device.ui
save, private_bytes = _device.save, _device.private_bytes
_a08 = _device._a08
_office_spec = importlib.util.spec_from_file_location('a08_office_web', Path(__file__).with_name('onlyoffice-browser.py'))
_office_web = importlib.util.module_from_spec(_office_spec)
_office_spec.loader.exec_module(_office_web)


def provenance(context, api):
    # This suite-local catalog is definition-hashed by the qualified runner. The
    # runner independently verifies installed APK bytes and signing certificate.
    catalog = json.loads((Path(__file__).resolve().parent.parent / 'cases/android-apps.json').read_text())
    require(catalog['schemaVersion'] == 1 and isinstance(catalog['apps'], list),
            'No candidate-pinned Android APK catalog')
    items = [entry for entry in catalog['apps'] if 'onlyoffice' in entry['serviceIds']]
    require(len(items) == 1, 'Official ONLYOFFICE Android APK signer and digest not independently established')
    app = items[0]
    android = context.get('android')
    require(isinstance(android, dict) and android.get('packageName') == 'com.onlyoffice.documents' and
            android.get('apkSha256') == app.get('sha256'),
            'Official Android package/provenance not pinned to this device')
    require(app.get('sourceUrl') ==
            'https://download.onlyoffice.com/install/mobile/android/onlyoffice-documents.apk' and
            app['sha256'] == 'bb070db8cfca3718415e1caa02becd409b4347d94c36d55621d417194fee0fa3' and
            re.fullmatch(r'[a-f0-9]{64}', app['signerSha256']) and
            app['packageName'] == 'com.onlyoffice.documents' and
            app['minApi'] <= api,
            'Official Android package/provenance not pinned to this device')
    return app['packageName']


def label(node):
    return ' '.join(filter(None, (node.get('text', ''), node.get('content-desc', ''))))


def app_ui(context, package):
    # UIAutomator's package is the installed official package, not an arbitrary
    # text label in another app, permission dialog or stale browser window.
    nodes = [node for node in ui(context) if node.get('package') == package]
    require(nodes, 'Official ONLYOFFICE UI is not in the foreground')
    return nodes


def tap(context, pattern):
    matches = [node for node in app_ui(context, context['android']['packageName'])
               if re.search(pattern, label(node), re.I)]
    require(len(matches) == 1, 'Ambiguous or missing official ONLYOFFICE control')
    bounds = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', matches[0].get('bounds', ''))
    require(bounds is not None, 'Office control has no device bounds')
    left, top, right, bottom = map(int, bounds.groups())
    require(0 <= left < right <= 1600 and 0 <= top < bottom <= 3400,
            'Office control outside owned emulator')
    adb(context, 'shell', 'input', 'tap', str((left + right) // 2), str((top + bottom) // 2))


def editor_readback(nodes, oracle):
    text = '\n'.join(label(node) for node in nodes)
    require(oracle['documentName'] in text and
            all(marker in text for marker in (oracle['ownerMarker'], oracle['editorMarker'])) and
            any(re.fullmatch(r'(?:Home|View|File)', label(node), re.I) for node in nodes),
            'Official Android editor has not exposed original ID and BOTH saved collaborator markers')


def assert_original(oracle):
    require(isinstance(oracle, dict) and set(oracle) == {'documentId', 'documentName', 'documentSha256',
        'seafileRepositoryId', 'owner', 'editor', 'deniedUser', 'ownerMarker', 'editorMarker'},
        'Foreign Office source oracle')
    require(re.fullmatch(r'[a-f0-9-]{36}', oracle['seafileRepositoryId']) and
            re.fullmatch(r'[a-f0-9]{64}', oracle['documentSha256']) and
            re.fullmatch(r'Native owner edit [a-f0-9]{24}', oracle['ownerMarker']) and
            re.fullmatch(r'Native second editor [a-f0-9]{24}', oracle['editorMarker']) and
            re.fullmatch(r'p0v3-[a-f0-9]{32}\.docx', oracle['documentName']) and
            len({oracle['owner'], oracle['editor'], oracle['deniedUser']}) == 3 and
            oracle['documentId'] == oracle['seafileRepositoryId'] + ':/' + oracle['documentName'],
            'Original Office document, collaboration or callback source authority missing')


def seafile_handoff_admission(context, invocation, artifact_directory):
    """Consume C1's *post-start* owner audit, never a predicted prestart SHA.

    C1 first pins the installed Seadroid APK and guest CA in this same running
    emulator, writes the nine-field owner receipt, and gates QClient entry. The
    prestart pathname is C1-controlled on the host; /case is its exact QClient
    bind mount. A hash-shaped proposed context value is not owner authority.
    """
    catalog = json.loads((Path(__file__).resolve().parent.parent / 'cases/android-apps.json').read_text())
    seafile = [app for app in catalog['apps'] if 'seafile' in app['serviceIds']]
    require(len(seafile) == 1 and seafile[0]['packageName'] == _device.PACKAGE,
            'No independently catalog-pinned Seafile Android handoff client')
    require(artifact_directory == '/case' and
            'seafileInstalledClientReceiptSha256' not in context and
            'qualificationGuestTrustGateSha256' not in context and
            'ownerAdoptionSha256' not in context and
            'ownerBridgeSha256' not in context and
            isinstance(context.get('seafileInstalledClientReceiptFile'), str),
            'Post-start owner receipt cannot be predeclared or caller-replaced')
    host_file = Path(context['seafileInstalledClientReceiptFile'])
    require(host_file.is_absolute() and host_file.name == 'seafile-installed-client.json' and
            host_file.parent.name == 'owner-proofs' and host_file.parent.parent.name != 'owner-proofs' and
            host_file.parent.parent != Path('/case') and
            str(host_file) == str(host_file.absolute()) and '..' not in host_file.parts,
            'Only the C1-approved case-local Seadroid receipt pathname is admitted')
    case = Path('/case')
    guest = json.loads(_a08.private(case / 'qualification-guest-gate.json', 65536),
                       object_pairs_hook=_a08.unique)
    trust = json.loads(_a08.private(case / 'qualification-guest-trust-gate.json', 65536),
                       object_pairs_hook=_a08.unique)
    require(set(guest) == {'invocationId', 'containerId', 'ownerBridgeSha256'} and
            guest['invocationId'] == invocation['invocationId'] and
            re.fullmatch(r'[a-f0-9]{64}', guest['containerId']) and
            re.fullmatch(r'[a-f0-9]{64}', guest['ownerBridgeSha256']) and
            set(trust) == {'invocationId', 'generationId', 'caSha256', 'ownerBridgeSha256',
                           'ownerAdoptionSha256', 'seafileInstalledClientReceiptSha256'} and
            trust['invocationId'] == invocation['invocationId'] and
            trust['generationId'] == invocation['binding']['generationId'] and
            trust['ownerBridgeSha256'] == guest['ownerBridgeSha256'] and
            re.fullmatch(r'[a-f0-9]{64}', context['caSha256']) and
            trust['caSha256'] == context['caSha256'] and
            re.fullmatch(r'[a-f0-9]{64}', trust['ownerAdoptionSha256']) and
            re.fullmatch(r'[a-f0-9]{64}', trust['seafileInstalledClientReceiptSha256']),
            'Unaudited original QClient guest/bridge/CA or future receipt SHA')
    data = _a08.private(case / 'owner-proofs/seafile-installed-client.json', 65536)
    require(_a08.sha(data) == trust['seafileInstalledClientReceiptSha256'],
            'Seafile installed-client bytes do not match the post-start C1 owner gate')
    receipt = json.loads(data, object_pairs_hook=_a08.unique)
    require(set(receipt) == {'schemaVersion', 'invocationId', 'generationId', 'api', 'serial',
            'packageName', 'apkSha256', 'signerSha256', 'guestCaAdoptionSha256'} and
            receipt['schemaVersion'] == 1 and receipt['invocationId'] == invocation['invocationId'] and
            receipt['generationId'] == invocation['binding']['generationId'] and
            receipt['api'] == context['android']['api'] and receipt['serial'] == context['android']['serial'] and
            receipt['packageName'] == _device.PACKAGE and receipt['apkSha256'] == seafile[0]['sha256'] and
            receipt['signerSha256'] == seafile[0]['signerSha256'] and
            receipt['guestCaAdoptionSha256'] == trust['ownerAdoptionSha256'],
            'Wrong Seadroid APK/guest/CA at the original Office mobile handoff')


def choose_office_from_seafile(context):
    """Upstream ONLYOFFICE's documented Seafile Shared Folder/Open-with path.
    Never use an invented Seafile cloud connector in ONLYOFFICE Documents.
    """
    options = [node for node in ui(context) if node.get('package') == 'android' and
               label(node) == 'ONLYOFFICE Documents']
    if not options:
        _device.tap(context, r'^(?:Open with|Edit with|Other apps)$')
        options = [node for node in ui(context) if node.get('package') == 'android' and
                   label(node) == 'ONLYOFFICE Documents']
    require(len(options) == 1, 'Seadroid Shared Folder did not offer ONLYOFFICE in the OS chooser')
    bounds = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', options[0].get('bounds', ''))
    require(bounds is not None, 'Official OS chooser lacks ONLYOFFICE device bounds')
    left, top, right, bottom = map(int, bounds.groups())
    require(0 <= left < right <= 1600 and 0 <= top < bottom <= 3400, 'Chooser outside emulator')
    adb(context, 'shell', 'input', 'tap', str((left + right) // 2), str((top + bottom) // 2))


def open_original_from_seafile(context, account, oracle):
    require(account['username'] == oracle['owner'], 'Handoff must use original Seafile owner')
    adb(context, 'shell', 'monkey', '-p', _device.PACKAGE,
        '-c', 'android.intent.category.LAUNCHER', '1')
    _device.onboard(context, **account, origin=_office_web.FILES)
    _device.tap(context, '^' + re.escape(oracle['documentName'][:-5]) + '$')
    require(any(oracle['documentName'] in label(node) for node in _device.app_ui(context)),
            'Official Seafile app did not display the original repository document')
    _device.tap(context, '^' + re.escape(oracle['documentName']) + '$')
    choose_office_from_seafile(context)


def execute(request):
    require(request.get('schemaVersion') == 1, 'Unknown Android invocation')
    invocation = request['invocation']; binding = invocation['binding']; phase = binding['phase']
    require(invocation['serviceId'] == 'onlyoffice' and invocation['surface'] == 'ANDROID' and
            invocation['variant'] in ('API34', 'API36') and phase in ('INSTALL', 'RESTORE'),
            'Foreign ONLYOFFICE UI journey')
    context = dict(request['context'], invocationId=invocation['invocationId'])
    api = int(invocation['variant'][3:]); package = provenance(context, api)
    # The original Seafile host is a fixed selected service endpoint, not a
    # caller-projected secondary cloud connector or an unproduced context key.
    require(context.get('seafileOrigin', _office_web.FILES) == _office_web.FILES and
            context['origin'] == request['url'] == 'https://office.datamancy.net/' and
            context['android']['api'] == api and
            not {'deviceAccountRevisionProofSha256', 'sourceAccountRevisionProofSha256'} & set(context),
            'Unapproved Office/Seafile origin, API or unissued device revision')
    # The independently installed same-guest Seadroid and CA owner gate below,
    # app-owned original DOCX/UI, and real native permissions are the device
    # authority. A hash-shaped account revision with no issuer is not evidence;
    # an imported authenticated account needs no forced second enrollment.
    if phase == 'RESTORE':
        oracle = request['sourceOracle']
        assert_original(oracle)
        receipt = _a08.startup(request, oracle,
            {'seafile-schema-init', 'seafile-users-init', 'onlyoffice-state-init'})
        require(receipt['isolationProofSha256'] == context['targetIsolationProofSha256'],
                'Original Office isolation or initializer history not adopted')
    else:
        require(request['sourceOracle'] is None and 'sourceOfficeOracle' not in context,
                'Office Android original cannot be caller-authored')
        source_file = Path(context['browserSourceOracleFile'])
        result_file = Path(context['browserSourceObservationFile'])
        require(source_file.name == 'oracle.json' and
                result_file == source_file.parent / 'native-result.json' and
                _a08.sha(_a08.private(source_file)) == context['browserSourceOracleSha256'] and
                _a08.sha(_a08.private(result_file)) == context['browserSourceObservationSha256'],
                'Office Android source files are not protected browser predecessor bytes')
        predecessor = _a08.read_json(result_file)
        require(predecessor['schemaVersion'] == 2 and predecessor['serviceId'] == 'onlyoffice' and
                predecessor['surface'] == 'WEB' and predecessor['variant'] == 'BROWSER' and
                predecessor['phase'] == 'INSTALL' and
                predecessor['generationId'] == binding['generationId'] and
                predecessor['artifacts']['oracle.json'] == context['browserSourceOracleSha256'] and
                predecessor['assertions'] and all(value is True for value in predecessor['assertions'].values()),
                'Office Android original browser edits were not completed')
        oracle = _a08.read_json(source_file)
        assert_original(oracle)
    _office_web.validate(oracle)
    accounts = json.loads(private_bytes(context['scopedAccountFile']))
    require(set(accounts) == {'owner', 'editor', 'deniedUser'} and
            all(set(entry) == {'username', 'password'} for entry in accounts.values()) and
            all(accounts[role]['username'] == oracle[role] for role in accounts),
            'Official Android original owner/editor/denied identities changed')
    native_accounts = _device._native.read_json(context['nativeCredentialsFile'])
    require(set(native_accounts) == {'owner', 'reader', 'outsider'} and
            all(set(entry) == {'username', 'password'} for entry in native_accounts.values()) and
            all(native_accounts[role]['username'] == oracle[original] and
                native_accounts[role]['password'] == accounts[original]['password']
                for role, original in (('owner', 'owner'), ('reader', 'editor'), ('outsider', 'deniedUser'))),
            'Android native readback credentials do not belong to original Office collaborators')
    seafile_handoff_admission(context, invocation, request['artifactDirectory'])  # Before ANY ADB.
    require(adb(context, 'shell', 'getprop', 'ro.build.version.sdk').strip() == str(api) and
            adb(context, 'shell', 'pm', 'path', package).strip().startswith('package:') and
            adb(context, 'shell', 'pm', 'path', _device.PACKAGE).strip().startswith('package:'),
            'Both pinned official Android apps must be present in this exact emulator')
    root = Path(request['artifactDirectory'])
    require(root.is_absolute() and root.resolve() == root and root.stat().st_uid == os.getuid() and
            stat.S_IMODE(root.stat().st_mode) == 0o700, 'Unowned Office evidence directory')
    save(root / 'office-device-owner-intent.json', {'phase': phase,
        'invocationId': invocation['invocationId'], 'username': oracle['owner'],
        'documentId': oracle['documentId']})
    open_original_from_seafile(context, accounts['owner'], oracle)
    editor_readback(app_ui(context, package), oracle)
    # Independently anchor the app-visible ORIGINAL to native Seafile stored DOCX bytes;
    # this does not replace the above real Android editor UI action.
    native_scope = dict(context, bridge=context['bridges']['files.datamancy.net']) if phase == 'RESTORE' else context
    native = _device._native.Client(_office_web.FILES, context['caFile'], phase=phase, scope=native_scope)
    native.login(native_accounts)
    saved = native.download(oracle['seafileRepositoryId'], oracle['documentName'])
    require(hashlib.sha256(saved).hexdigest() == oracle['documentSha256'] and
            all(marker in _office_web.docx_text(saved) for marker in
                (oracle['ownerMarker'], oracle['editorMarker'])),
            'Official Android document differs from the original two native editor saves')
    # API bytes alone cannot substitute for an app-owned rendered collaborator readback.
    editor_readback(app_ui(context, package), oracle)
    save(root / 'office-device-outsider-intent.json', {'phase': phase,
        'invocationId': invocation['invocationId'], 'username': oracle['deniedUser'],
        'documentId': oracle['documentId']})
    adb(context, 'shell', 'monkey', '-p', _device.PACKAGE,
        '-c', 'android.intent.category.LAUNCHER', '1')
    _device.tap(context, r'^(?:switch account|accounts|account)$')
    _device.onboard(context, **accounts['deniedUser'], origin=_office_web.FILES)
    seafile_ui = '\n'.join(label(node) for node in _device.app_ui(context))
    require(oracle['documentName'] not in seafile_ui and
            oracle['documentName'][:-5] not in seafile_ui,
            'Seadroid outsider can enumerate the original Office repository')
    adb(context, 'shell', 'monkey', '-p', package, '-c', 'android.intent.category.LAUNCHER', '1')
    outsider_ui = '\n'.join(label(node) for node in app_ui(context, package))
    require(oracle['documentName'] not in outsider_ui and
            oracle['ownerMarker'] not in outsider_ui and oracle['editorMarker'] not in outsider_ui and
            native.denied(oracle['seafileRepositoryId'], oracle['documentName'], 'outsider') and
            native.denied(oracle['seafileRepositoryId'], oracle['documentName'], 'reader'),
            'Uninvited or revoked official Android identity can read original document')
    assertions = {'client-login': True, 'client-workflow': True, 'client-authorization-denial': True}
    if phase == 'RESTORE':
        assertions.update({'source-oracle-readback': True, 'restore-isolation': True,
                           'bootstrap-not-replayed': True})
    require(set(invocation['requiredAssertions']) == set(assertions) and all(assertions.values()),
            'ONLYOFFICE Android assertion incomplete')
    proof = {'phase': phase, 'package': package, 'api': api,
             'originalDocumentId': oracle['documentId'], 'documentSha256': oracle['documentSha256'],
             'originalTwoEditors': [oracle['owner'], oracle['editor']]}
    artifact = save(root / 'onlyoffice-android-proof.json', proof)
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
            'assertions': assertions, 'artifacts': {'onlyoffice-android-proof.json': artifact}}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    try:
        save(args.result, execute(json.loads(private_bytes(args.request))))
    except Exception:
        raise SystemExit('Official ONLYOFFICE Android prerequisite absent or UI uncertain; retain original state') from None


if __name__ == '__main__':
    main()

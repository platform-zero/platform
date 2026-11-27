#!/usr/bin/python3
"""ONLYOFFICE native callback guard, persistent pending ledger and original Seafile DOCX.

The browser variant edits the document through two distinct official editor sessions.
This native variant independently reads the SAME original ID/bytes and original
completed callback ledger. It makes ONE separately journalled synthetic status-1
callback attempt, checks durable PENDING, and NEVER resends that uncertain operation.
RESTORE makes no callback send, document creation or editor write. No generic health.
"""
if not __debug__:
    raise SystemExit('Optimized Python refused before imports or effects')
import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import re
import secrets
import time


def sibling(name):
    spec = importlib.util.spec_from_file_location('a08_' + name.replace('-', '_'), Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


_a08 = sibling('a08_collaboration.py')
_web = sibling('onlyoffice-browser.py')
_seafile = sibling('seafile-native.py')
_native_control = sibling('native_control.py')


def signed(body, secret, purpose='callback'):
    _a08.require(re.fullmatch(r'[a-f0-9]{64}', secret) and
                 isinstance(body, dict) and body.keys() >= {'key', 'status'},
                 'Office callback not scoped to native original state')
    now = int(time.time())
    claims = {**body, 'operation': purpose, 'iat': now, 'exp': now + 300}
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value, sort_keys=True, separators=(',', ':'),
            allow_nan=False).encode()).decode().rstrip('=')
    material = part({'alg': 'HS256'}) + '.' + part(claims)
    signature = base64.urlsafe_b64encode(hmac.new(secret.encode(), material.encode(),
        hashlib.sha256).digest()).decode().rstrip('=')
    return _a08.encoded(body | {'token': material + '.' + signature})


def operation_key(body):
    return 'office-callback-v2:' + _a08.sha(_a08.encoded(body).rstrip(b'\n'))


def ledger(context, key, control):
    """Read the existing fixed backend collector through this case's one-use native
    spool. The owner derives its executable/spec; no adapter-selected path or CLI.
    """
    _a08.require(re.fullmatch(r'office-callback-v2:[a-f0-9]{64}', key) and
        re.fullmatch(r'q-[a-f0-9]{12}', context['targetGeneration']) and
        re.fullmatch(r'[a-f0-9]{64}', context['callbackRuntimeFingerprint']) and
        re.fullmatch(r'[a-f0-9]{64}', context['backendImageId']) and
        re.fullmatch(r'q-[a-f0-9]{12}-[a-z][a-z0-9-]{0,23}', context['callbackDeploymentName']) and
        context['callbackDeploymentName'].startswith(context['targetGeneration'] + '-') and
        not {'callbackCollectorExecutable', 'callbackCollectorSha256',
             'callbackLedgerReadOnlyFile'} & set(context),
        'Foreign native Office generation, backend or callback key')
    record = control.call('OFFICE_CALLBACK', {'action': 'READ_LEDGER', 'operationKey': key})
    _a08.require(set(record) == {'schemaVersion', 'generation', 'deploymentName',
        'runtimeFingerprint', 'backendContainerId', 'backendImageId', 'stateVolume',
        'operationKey', 'completedCount', 'callbackState', 'replayAdmission', 'nativeCollectorSha256'} and
        record['schemaVersion'] == 1 and record['generation'] == context['targetGeneration'] and
        record['deploymentName'] == context['callbackDeploymentName'] and
        record['runtimeFingerprint'] == context['callbackRuntimeFingerprint'] and
        record['backendImageId'] == context['backendImageId'] and
        record['stateVolume'] == 'p0v3-live-' + record['deploymentName'] + '-volume-seafile-state' and
        re.fullmatch(r'[a-f0-9]{64}', record['backendContainerId']) and
        re.fullmatch(r'[a-f0-9]{64}', record['nativeCollectorSha256']) and
        record['operationKey'] == key and
        type(record['completedCount']) is int and 2 <= record['completedCount'] <= 100000 and
        record['callbackState'] in (None, 'pending', 'done') and
        record['replayAdmission'] == ('new-only' if record['callbackState'] is None else 'deny'),
        'Office native CID/owned volume/admission proof changed after query')
    return record['completedCount'], record['callbackState'], record['backendContainerId']


def document(client, oracle):
    _web.validate(oracle)
    data = client.download(oracle['seafileRepositoryId'], oracle['documentName'])
    _a08.require(_a08.sha(data) == oracle['documentSha256'] and
        all(marker in _web.docx_text(data) for marker in (oracle['ownerMarker'], oracle['editorMarker'])),
        'Native two-user saved DOCX original ID/content/crypto changed')
    _a08.require(client.denied(oracle['seafileRepositoryId'], oracle['documentName'], 'outsider') and
        client.denied(oracle['seafileRepositoryId'], oracle['documentName'], 'reader'),
        'Original uninvited and revoked Office principals regained authority')


def execute(request, client_factory=_seafile.Client, control_factory=_native_control.NativeCaseControl):
    _a08.require(request.get('schemaVersion') == 1, 'Unknown Office native invocation')
    invocation = request['invocation']; phase = invocation['binding']['phase']
    _a08.require(invocation['serviceId'] == 'onlyoffice' and invocation['surface'] == 'HEADLESS' and
        invocation['variant'] == 'NATIVE' and phase in ('INSTALL', 'RESTORE'), 'Foreign Office native journey')
    expected = {'authorization-denial', 'callback-authentication', 'callback-replay-denial', 'two-user-editing'}
    if phase == 'RESTORE': expected.update({'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'})
    _a08.require(set(invocation['requiredAssertions']) == expected, 'Office native proof contract changed')
    context = request['context']
    native_fields = {'targetGeneration', 'callbackDeploymentName', 'callbackRuntimeFingerprint',
        'backendImageId'}
    _a08.require(native_fields <= set(context) and not {'callbackCollectorExecutable',
        'callbackCollectorSha256', 'callbackLedgerReadOnlyFile'} & set(context) and
        context['targetGeneration'] == invocation['binding']['generationId'],
        'Only fixed bound native backend collector may observe Office callback replay')
    # Constructing the case-owned control is local; no collector call or native
    # effect occurs until after the original-source and restore proofs below.
    control = control_factory(Path(request['artifactDirectory']), invocation['invocationId'])
    if phase == 'RESTORE':
        oracle = request['sourceOracle']
        _a08.require(isinstance(oracle, dict) and set(oracle) ==
            {'officeSource', 'pendingOperationKey', 'completedCallbackCount'} and
            type(oracle['completedCallbackCount']) is int and 2 <= oracle['completedCallbackCount'] <= 100000,
            'Foreign native Office original oracle or callback count')
        _web.validate(oracle['officeSource'])
        receipt = _a08.startup(request, oracle,
            {'seafile-schema-init', 'seafile-users-init', 'onlyoffice-state-init'})
        _a08.require(receipt['isolationProofSha256'] == context['targetIsolationProofSha256'],
            'Office restored ledger not held in isolated generation')
    else:
        _a08.require(request['sourceOracle'] is None, 'Office install cannot inherit restore oracle')
        source_file = Path(context['browserSourceOracleFile'])
        result_file = Path(context['browserSourceObservationFile'])
        _a08.require(source_file.name == 'oracle.json' and
            result_file == source_file.parent / 'native-result.json' and
            _a08.sha(_a08.private(source_file)) == context['browserSourceOracleSha256'] and
            _a08.sha(_a08.private(result_file)) == context['browserSourceObservationSha256'],
            'Office original browser source files are not completed predecessor bytes')
        predecessor = _a08.read_json(result_file)
        _a08.require(predecessor['schemaVersion'] == 2 and predecessor['serviceId'] == 'onlyoffice' and
            predecessor['surface'] == 'WEB' and predecessor['variant'] == 'BROWSER' and
            predecessor['phase'] == 'INSTALL' and
            predecessor['generationId'] == invocation['binding']['generationId'] and
            predecessor['artifacts']['oracle.json'] == context['browserSourceOracleSha256'] and
            predecessor['assertions'] and all(value is True for value in predecessor['assertions'].values()),
            'Original Office browser edit did not complete successfully')
        original = _a08.read_json(source_file)
        _web.validate(original)
        oracle = {'officeSource': original, 'pendingOperationKey': '', 'completedCallbackCount': 0}
    native_scope = dict(context, bridge=context['bridges']['files.datamancy.net']) if phase == 'RESTORE' else context
    # C1 supplies the selected sealed issuer bundle as caFile; no second,
    # unproduced Seafile CA path may override Office's original-host trust.
    files = client_factory('https://files.datamancy.net/', context['caFile'],
        phase=phase, scope=native_scope)
    accounts = _seafile.read_json(context['seafileCredentialsFile'])
    _a08.require(set(accounts) == {'owner', 'reader', 'outsider'} and
        all(accounts[role]['username'] == oracle['officeSource'][original]
            for role, original in (('owner', 'owner'), ('reader', 'editor'), ('outsider', 'deniedUser'))),
        'Native Office source principals differ from original editors and outsider')
    files.login(accounts)
    document(files, oracle['officeSource'])
    initial_count, initial_state, initial_cid = ledger(context, oracle['pendingOperationKey'] if phase == 'RESTORE' else
        'office-callback-v2:' + '0' * 64, control)
    _a08.require(initial_count >= 2 and (phase == 'RESTORE' or initial_state is None),
        'Two original native Office callbacks missing or an INSTALL intent was reused')
    if phase == 'INSTALL':
        office = _a08.ScopedHttps(context, 'office.datamancy.net', phase)
        files_https = _a08.ScopedHttps(context, 'files.datamancy.net', phase)
        invalid = b'{"key":"p0v3-invalid","status":6,"url":"https://office.datamancy.net/cache/files/invalid"}'
        _a08.artifact(request['artifactDirectory'], 'office-unsigned-denial-intent.json',
            _a08.encoded({'invocationId': invocation['invocationId'], 'bodySha256': _a08.sha(invalid)}))
        status, _, _ = files_https.request('POST', '/onlyoffice/editor-callback/', invalid,
            {'Content-Type': 'application/json'})
        _a08.require(status == 403, 'Unsigned native Office callback reached document handler')
        secret = _a08.private(context['officeJwtSecretFile'], 256).decode().strip()
        body = {'key': 'p0v3-guard-' + secrets.token_hex(12), 'status': 1}
        wrong_purpose = signed(body, secret, purpose='convert')
        _a08.artifact(request['artifactDirectory'], 'office-wrong-purpose-intent.json',
            _a08.encoded({'invocationId': invocation['invocationId'], 'bodySha256': _a08.sha(wrong_purpose)}))
        denied, _, _ = files_https.request('POST', '/onlyoffice/editor-callback/',
            wrong_purpose, {'Content-Type': 'application/json'})
        _a08.require(denied == 403, 'Wrong-purpose authenticated callback reached native ledger')
        conversion = _a08.encoded({'key': 'not-signed', 'filetype': 'docx', 'outputtype': 'pdf',
                                   'url': 'https://files.datamancy.net/foreign'})
        _a08.artifact(request['artifactDirectory'], 'office-conversion-denial-intent.json',
            _a08.encoded({'invocationId': invocation['invocationId'], 'bodySha256': _a08.sha(conversion)}))
        convert_status, convert_reply, _ = office.request('POST', '/ConvertService.ashx', conversion,
            {'Content-Type': 'application/json'})
        _a08.require(convert_status in (401, 403) or
            (convert_status == 200 and json.loads(convert_reply).get('error') == -8),
            'Unsigned Office conversion gained private bytes')
        blocked, _, _ = office.request('GET', '/cache/files/foreign/output.docx')
        _a08.require(blocked == 403, 'Unsigned Office cache exposed a native document')
        key = operation_key(body)
        _a08.artifact(request['artifactDirectory'], 'office-callback-intent.json',
            _a08.encoded({'invocationId': invocation['invocationId'], 'callbackOperationKey': key,
                          'sourceDocumentId': oracle['officeSource']['documentId']}))
        # ONE signed synthetic status-1 attempt, no repeat even on lost acknowledgement.
        result, _, _ = files_https.request('POST', '/onlyoffice/editor-callback/', signed(body, secret),
            {'Content-Type': 'application/json'})
        _a08.require(result in (409, 502, 503), 'Synthetic non-document callback unexpectedly saved a document')
        completed, state, cid = ledger(context, key, control)
        _a08.require(completed == initial_count and state == 'pending' and cid == initial_cid,
                     'Original completed Office callbacks changed or uncertain operation was not fenced')
        document(files, oracle['officeSource'])
        oracle['pendingOperationKey'] = key
        oracle['completedCallbackCount'] = completed
    else:
        _a08.require(re.fullmatch(r'office-callback-v2:[a-f0-9]{64}', oracle['pendingOperationKey']) and
            initial_count == oracle['completedCallbackCount'] and initial_state == 'pending',
            'Original completed callback count or pending operation changed on RESTORE')
        document(files, oracle['officeSource'])
    proof = {'originalDocumentId': oracle['officeSource']['documentId'],
             'originalDocumentSha256': oracle['officeSource']['documentSha256'],
             'pendingCallbackKey': oracle['pendingOperationKey'],
             'completedCallbackCount': oracle['completedCallbackCount'], 'phase': phase,
             'noUncertainCallbackReplay': True}
    artifact = _a08.artifact(request['artifactDirectory'], 'onlyoffice-native-proof.json', _a08.encoded(proof))
    return {'schemaVersion': 1, 'invocationId': invocation['invocationId'], 'oracle': oracle,
        'assertions': {name: True for name in sorted(expected)},
        'artifacts': {'onlyoffice-native-proof.json': artifact}}


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--request', required=True)
    parser.add_argument('--result', required=True); args = parser.parse_args()
    try:
        value = execute(_a08.read_json(args.request))
        _a08.artifact(Path(args.result).parent, Path(args.result).name, _a08.encoded(value))
    except Exception:
        raise SystemExit('Office native original/callback uncertain; retain pending operation and do not resend') from None


if __name__ == '__main__':
    main()

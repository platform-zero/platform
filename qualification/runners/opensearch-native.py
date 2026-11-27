#!/usr/bin/python3
"""Host-native original OpenSearch document/history and mTLS-role denial.

One per-case native control asks for fixed actions. Only the retained owner may
construct the privileged request or invoke the sealed namespace actor. This adapter
reopens original-byte case projections; no QClient /case, CLI, socket or replay.
"""
if not __debug__: raise SystemExit('Optimized Python refused before imports')
import importlib.util
import json
import os
from pathlib import Path
import re


def sibling(name, identity):
    spec = importlib.util.spec_from_file_location(identity, Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


a = sibling('a12_private.py', 'a12_private')
_control = sibling('native_control.py', 'opensearch_case_control')
_projection = sibling('native_projection.py', 'opensearch_native_projection')
INDEX = 'p0v3-private-history'; DOCUMENT = 'original-private-event'
ROLES = {'CREATE': 'ADMIN', 'DOCUMENT': 'ADMIN', 'HISTORY': 'ADMIN', 'DENY': 'NODE'}
TAGS = {'CREATE': 'original-create', 'DOCUMENT': 'original-get',
        'HISTORY': 'original-history', 'DENY': 'node-denial'}
REQ = {'operation', 'binding', 'role', 'action', 'ca', 'adminCert', 'adminKey', 'nodeCert',
       'nodeKey', 'serverLeafSha256', 'originalDocumentSha256', 'body', 'sourceStopped',
       'sourceStoppedProofSha256', 'responseFile'}
BIND = {'generationId', 'invocationId', 'caseDirectory', 'caseIntentSha256',
        'caseClaimSha256', 'serviceId', 'phase', 'targetMemberName', 'targetFingerprint'}
RESULT = {'operation', 'invocationId', 'caseClaimSha256', 'targetFingerprint',
          'targetContainerId', 'targetPid', 'targetNetnsInode', 'clientPid', 'requestSha256',
          'role', 'action', 'status', 'serverLeafSha256', 'originalDocumentSha256',
          'responseFile', 'responseSha256'}


def operation_id(invocation, action):
    a.require(action in ROLES, 'No native OpenSearch action')
    return 'nq-' + a.sha((invocation + '\nopensearch\n' + TAGS[action]).encode())[:12]


def original_document(request, native):
    invocation = request['invocation']; binding = invocation['binding']
    keys = ('ca', 'adminCert', 'adminKey', 'nodeCert', 'nodeKey')
    a.require(isinstance(native, dict) and all(
        re.fullmatch(r'[a-f0-9]{64}', native[key + 'Sha256']) and
        native[key + 'File'].startswith('/mnt/media/p0-v3/runtime-deployments/') for key in keys) and
        re.fullmatch(r'[a-f0-9]{64}', native['serverLeafSha256']),
        'Original admin/node mTLS pin not generation-owned')
    mtls = {key + 'Sha256': native[key + 'Sha256'] for key in keys}
    mtls['serverLeafSha256'] = native['serverLeafSha256']
    if binding['phase'] == 'INSTALL':
        a.require(request['sourceOracle'] is None, 'INSTALL cannot adopt an original oracle')
        item = {'privateText': 'a12-original-native-search-' + invocation['invocationId'],
                'sourceGeneration': binding['generationId'], 'version': 1}
    else:
        source = request['sourceOracle']
        a.require(isinstance(source, dict) and set(source) ==
                  {'originalDocument', 'documentId', 'index', 'sequence', 'primaryTerm', 'originalMtls'} and
                  source['originalMtls'] == mtls and source['index'] == INDEX and
                  source['documentId'] == DOCUMENT and type(source['sequence']) is int and
                  source['sequence'] >= 0 and type(source['primaryTerm']) is int and source['primaryTerm'] > 0,
                  'Original source document, sequence or mTLS changed')
        item = source['originalDocument']
    a.require(isinstance(item, dict) and set(item) == {'privateText', 'sourceGeneration', 'version'} and
              type(item['version']) is int and item['version'] == 1 and
              re.fullmatch(r'a12-original-native-search-[a-z][a-z0-9-]{0,95}', item['privateText']) and
              re.fullmatch(r'q-[a-f0-9]{12}', item['sourceGeneration']) and
              (binding['phase'] == 'RESTORE' or item['sourceGeneration'] == binding['generationId']) and
              (binding['phase'] == 'INSTALL' or item['sourceGeneration'] != binding['generationId']),
              'Foreign original indexed document')
    raw = json.dumps(item, separators=(',', ':'), ensure_ascii=True).encode()
    return item, mtls, a.sha(raw)


def checked_projection(root, invocation, context, item, mtls, document_sha, action, projection):
    """Rebind raw native DTO hashes, sealed original claim, role and actor identity."""
    binding = invocation['binding']; phase = binding['phase']; native = context['opensearchNative']
    op = operation_id(invocation['invocationId'], action)
    wire, result, body = _projection.originals(root, op, projection)
    a.require(set(wire) == REQ and set(result) == RESULT and
              isinstance(wire['binding'], dict) and set(wire['binding']) == BIND,
              'Original native DTO fields changed')
    claim = os.environ.get('P0V3_NATIVE_CASE_CLAIM_SHA256', '')
    a.require(re.fullmatch(r'[a-f0-9]{64}', claim) and
              re.fullmatch(r'[a-f0-9]{64}', context['opensearchNativeFingerprint']) and
              context['opensearchNativeMemberName'].startswith(binding['generationId'] + '-'),
              'Original native claim, member or fingerprint absent')
    expected_binding = {'generationId': binding['generationId'], 'invocationId': invocation['invocationId'],
        'caseDirectory': str(root), 'caseIntentSha256': a.sha(a.protected(root / 'intent.json', 65536)),
        'caseClaimSha256': claim, 'serviceId': 'opensearch', 'phase': phase,
        'targetMemberName': context['opensearchNativeMemberName'],
        'targetFingerprint': context['opensearchNativeFingerprint']}
    outbox = (Path('/mnt/media/p0-v3/release-generations') / binding['generationId'] /
              'native-qualification' / invocation['invocationId'])
    response_path = str(outbox / (op + '.response'))
    a.require(wire['operation'] == op and wire['binding'] == expected_binding and
              wire['action'] == action and wire['role'] == ROLES[action] and
              wire['serverLeafSha256'] == native['serverLeafSha256'] == mtls['serverLeafSha256'] and
              wire['originalDocumentSha256'] == document_sha and
              wire['responseFile'] == response_path and
              (phase == 'INSTALL' or action != 'CREATE'),
              'Foreign native action, binding, original document or response owner')
    for key in ('ca', 'adminCert', 'adminKey', 'nodeCert', 'nodeKey'):
        a.require(wire[key] == {'path': native[key + 'File'], 'sha256': native[key + 'Sha256']},
                  'Original sealed mTLS material or role changed')
    if phase == 'INSTALL':
        a.require(wire['sourceStopped'] is None and wire['sourceStoppedProofSha256'] is None,
                  'INSTALL inherited source-stop authority')
    else:
        a.require(wire['sourceStopped'] == {'path': context['sourceStoppedResultFile'],
                                            'sha256': context['sourceStoppedResultSha256']} and
                  wire['sourceStoppedProofSha256'] == context['sourceStoppedProofSha256'] and
                  re.fullmatch(r'[a-f0-9]{64}', wire['sourceStoppedProofSha256']),
                  'Original source-stop proof changed')
    a.require((wire['body'] is None if action != 'CREATE' else
               isinstance(wire['body'], dict) and set(wire['body']) == {'path', 'sha256'} and
               wire['body']['path'] == str(outbox / (op + '.body.json')) and
               wire['body']['sha256'] == document_sha), 'Original CREATE body changed')
    expected_status = 201 if action == 'CREATE' else 200
    a.require(result['operation'] == op and result['invocationId'] == invocation['invocationId'] and
              result['caseClaimSha256'] == claim and
              result['targetFingerprint'] == context['opensearchNativeFingerprint'] and
              re.fullmatch(r'[a-f0-9]{64}', result['targetContainerId']) and
              all(type(result[key]) is int and result[key] > 1 for key in
                  ('targetPid', 'targetNetnsInode', 'clientPid')) and
              result['role'] == ROLES[action] and result['action'] == action and
              result['serverLeafSha256'] == native['serverLeafSha256'] and
              result['originalDocumentSha256'] == document_sha and
              result['responseFile'] == response_path and
              type(result['status']) is int and
              (result['status'] in (401, 403) if action == 'DENY' else result['status'] == expected_status) and
              (action != 'DENY' or item['privateText'].encode() not in body),
              'Actual mTLS-role native result or original target identity changed')
    # native_projection independently binds result.requestSha256 to RAW native request bytes
    # and result.responseSha256 to RAW body bytes, not the outer spool request digest.
    return result['status'], body, result


def execute(request, control_factory=_control.NativeCaseControl):
    invocation = request['invocation']; context = request['context']; phase = invocation['binding']['phase']
    a.require(invocation['serviceId'] == 'opensearch' and invocation['variant'] == 'NATIVE' and
              invocation['surface'] == 'HEADLESS', 'Foreign original native OpenSearch case')
    root = a.host_native_gate(request, 'opensearch')
    if phase == 'RESTORE': a.startup(request, ['opensearch-config-init', 'opensearch-security-init'])
    else: a.require(phase == 'INSTALL' and request['sourceOracle'] is None, 'Foreign original index')
    item, mtls, document_sha = original_document(request, context['opensearchNative'])
    control = control_factory(root, invocation['invocationId'])
    def actor(action):
        a.require(action in ROLES and (phase == 'INSTALL' or action != 'CREATE'),
                  'RESTORE must never recreate the original indexed document')
        # Action-only payload. The owner derives all original request/body/binding/credentials.
        projection = control.call('OPENSEARCH', {'action': action})
        return checked_projection(root, invocation, context, item, mtls, document_sha, action, projection)
    if phase == 'INSTALL':
        status, raw, _ = actor('CREATE')
        a.require(_projection.document(raw)['_id'] == DOCUMENT,
                  'Original native indexed document creation uncertain; no replay')
    status, raw, observed = actor('DOCUMENT')
    record = _projection.document(raw)
    a.require(status == 200 and record['_id'] == DOCUMENT and record['_index'] == INDEX and
              record['_source'] == item and type(record['_seq_no']) is int and record['_seq_no'] >= 0 and
              type(record['_primary_term']) is int and record['_primary_term'] > 0,
              'Original native indexed document/sequence not preserved')
    status, raw, _ = actor('HISTORY')
    a.require(status == 200 and any(hit['_id'] == DOCUMENT and hit['_source'] == item for hit in
              _projection.document(raw)['hits']['hits']),
              'Original historical indexed query not read from target')
    denied, denial, _ = actor('DENY')
    a.require(denied in (401, 403) and item['privateText'].encode() not in denial,
              'Node mTLS principal read restricted original indexed data')
    oracle = {'originalDocument': item, 'documentId': DOCUMENT, 'index': INDEX,
              'sequence': record['_seq_no'], 'primaryTerm': record['_primary_term'], 'originalMtls': mtls}
    if phase == 'RESTORE': a.require(oracle == request['sourceOracle'],
                                   'Original index document/sequence or mTLS material changed')
    return a.complete(request, oracle, {'index': INDEX, 'documentId': DOCUMENT,
        'originalSha256': document_sha, 'nodeDeniedStatus': denied,
        'nativeContainerId': observed['targetContainerId'],
        'nativeNetnsInode': observed['targetNetnsInode']}, 'opensearch-native')


if __name__ == '__main__': a.cli(execute)

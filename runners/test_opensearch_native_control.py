"""Synthetic, source-only typed owner projections; never an OpenSearch receipt."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location('opensearch_native_control_unit',
    Path(__file__).with_name('opensearch-native.py'))
native = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(native)
GEN = 'q-0123456789ab'
INVOCATION = 'case-01234567-89ab-cdef-0123-456789abcdef'
CLAIM = 'c' * 64


def encoded(value): return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode()
def sha(value): return hashlib.sha256(value).hexdigest()


class OpenSearchControlTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='host-opensearch-unit-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.root.chmod(0o700)
        member = GEN + '-opensearch'
        base = '/mnt/media/p0-v3/runtime-deployments/' + member + '/opensearch-'
        metadata = {key + 'File': base + key + '.pem' for key in
                    ('ca', 'adminCert', 'adminKey', 'nodeCert', 'nodeKey')}
        metadata.update({key + 'Sha256': 'a' * 64 for key in
                         ('ca', 'adminCert', 'adminKey', 'nodeCert', 'nodeKey')})
        metadata['serverLeafSha256'] = 'b' * 64
        self.context = {'opensearchNative': metadata,
                        'opensearchNativeMemberName': member, 'opensearchNativeFingerprint': 'e' * 64}
        self.invocation = {'serviceId': 'opensearch', 'surface': 'HEADLESS', 'variant': 'NATIVE',
            'invocationId': INVOCATION, 'binding': {'phase': 'INSTALL', 'generationId': GEN},
            'requiredAssertions': ['authorization-denial', 'historical-results',
                                   'index-authorization', 'index-query']}
        self.request = {'invocation': self.invocation, 'context': self.context,
                        'artifactDirectory': str(self.root), 'sourceOracle': None}
        self.put('intent.json', encoded(self.invocation))
        self.put('context.json', encoded(self.context))
        env = mock.patch.dict(os.environ, {'P0V3_CASE_ARTIFACT_DIR': str(self.root),
            'P0V3_NATIVE_CASE_CLAIM_SHA256': CLAIM})
        env.start(); self.addCleanup(env.stop)

    def put(self, name, raw):
        path = self.root / name
        path.write_bytes(raw); path.chmod(0o600)
        return path

    class Actor:
        def __init__(self, test):
            self.t = test; self.actions = []; self.changes = {}
            self.folder = test.root / 'owner-native'; self.folder.mkdir(mode=0o700)
        def call(self, family, payload):
            t = self.t
            assert family == 'OPENSEARCH' and set(payload) == {'action'}
            action = payload['action']; self.actions.append(action)
            op = native.operation_id(INVOCATION, action)
            binding = {'generationId': t.invocation['binding']['generationId'],
                'invocationId': INVOCATION, 'caseDirectory': str(t.root),
                'caseIntentSha256': sha((t.root / 'intent.json').read_bytes()),
                'caseClaimSha256': CLAIM, 'serviceId': 'opensearch',
                'phase': t.invocation['binding']['phase'],
                'targetMemberName': t.context['opensearchNativeMemberName'],
                'targetFingerprint': t.context['opensearchNativeFingerprint']}
            item, _, document_sha = native.original_document(t.request, t.context['opensearchNative'])
            home = Path('/mnt/media/p0-v3/release-generations') / binding['generationId'] / 'native-qualification' / INVOCATION
            metadata = t.context['opensearchNative']
            dto = {'operation': op, 'binding': binding, 'role': native.ROLES[action], 'action': action,
                **{key: {'path': metadata[key + 'File'], 'sha256': metadata[key + 'Sha256']}
                   for key in ('ca', 'adminCert', 'adminKey', 'nodeCert', 'nodeKey')},
                'serverLeafSha256': metadata['serverLeafSha256'], 'originalDocumentSha256': document_sha,
                'body': {'path': str(home / (op + '.body.json')), 'sha256': document_sha} if action == 'CREATE' else None,
                'sourceStopped': None, 'sourceStoppedProofSha256': None,
                'responseFile': str(home / (op + '.response'))}
            if binding['phase'] == 'RESTORE':
                dto['sourceStopped'] = {'path': t.context['sourceStoppedResultFile'],
                                        'sha256': t.context['sourceStoppedResultSha256']}
                dto['sourceStoppedProofSha256'] = t.context['sourceStoppedProofSha256']
            body = (encoded({'_id': native.DOCUMENT}) if action == 'CREATE' else
                    encoded({'_id': native.DOCUMENT, '_index': native.INDEX, '_source': item,
                             '_seq_no': 2, '_primary_term': 1}) if action == 'DOCUMENT' else
                    encoded({'hits': {'hits': [{'_id': native.DOCUMENT, '_source': item}]}}) if action == 'HISTORY' else b'')
            dto.update(self.changes.get('nativeRequest', {}))
            raw_dto = encoded(dto)
            result = {'operation': op, 'invocationId': INVOCATION, 'caseClaimSha256': CLAIM,
                'targetFingerprint': binding['targetFingerprint'], 'targetContainerId': 'd' * 64,
                'targetPid': 123, 'targetNetnsInode': 456, 'clientPid': 789,
                'requestSha256': sha(raw_dto), 'role': native.ROLES[action], 'action': action,
                'status': (201 if action == 'CREATE' else 403 if action == 'DENY' else 200),
                'serverLeafSha256': metadata['serverLeafSha256'],
                'originalDocumentSha256': document_sha, 'responseFile': dto['responseFile'],
                'responseSha256': sha(body)}
            result.update(self.changes.get('nativeResult', {}))
            raw_result = encoded(result)
            files = {'nativeRequest': (op + '.request.json', raw_dto),
                     'nativeResult': (op + '.result.json', raw_result), 'response': (op + '.response', body)}
            pins = {'schemaVersion': 2}
            for name, (filename, raw) in files.items():
                path = self.folder / filename; path.write_bytes(raw); path.chmod(0o600)
                pins[name] = {'relativePath': 'owner-native/' + filename, 'sha256': sha(raw)}
            pins.update(self.changes.get('projection', {}))
            return pins

    def test_host_mode_one_control_and_four_action_only_calls(self):
        actor = self.Actor(self)
        made = []
        def factory(root, invocation):
            made.append((root, invocation)); return actor
        result = native.execute(self.request, control_factory=factory)
        self.assertEqual(made, [(self.root, INVOCATION)])
        self.assertEqual(actor.actions, ['CREATE', 'DOCUMENT', 'HISTORY', 'DENY'])
        self.assertEqual(result['oracle']['sequence'], 2)
        self.assertEqual(result['oracle']['primaryTerm'], 1)
        self.assertEqual(result['oracle']['originalMtls']['serverLeafSha256'], 'b' * 64)

    def test_misbound_native_request_result_body_or_projection_refused(self):
        for part, value in (('nativeRequest', {'role': 'NODE'}),
                            ('nativeRequest', {'binding': {'caseClaimSha256': '0' * 64}}),
                            ('nativeRequest', {'serverLeafSha256': '0' * 64}),
                            ('nativeRequest', {'originalDocumentSha256': '0' * 64}),
                            ('nativeResult', {'requestSha256': '0' * 64}),
                            ('nativeResult', {'responseSha256': '0' * 64}),
                            ('nativeResult', {'status': 200}),
                            ('nativeResult', {'targetNetnsInode': 0}),
                            ('projection', {'response': {'relativePath': '/foreign', 'sha256': '0' * 64}})):
            with self.subTest(part=part, value=value):
                # A failed attempt cannot be retried in its case; use a fresh synthetic case fixture.
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary); root.chmod(0o700)
                    original = self.root; self.root = root
                    self.request['artifactDirectory'] = str(root)
                    self.put('intent.json', encoded(self.invocation)); self.put('context.json', encoded(self.context))
                    os.environ['P0V3_CASE_ARTIFACT_DIR'] = str(root)
                    actor = self.Actor(self); actor.changes[part] = value
                    with self.assertRaises((ValueError, KeyError, FileNotFoundError)):
                        native.execute(self.request, control_factory=lambda *_: actor)
                    self.root = original
                    self.request['artifactDirectory'] = str(original)
                    os.environ['P0V3_CASE_ARTIFACT_DIR'] = str(original)

    def test_lost_ack_blocks_later_action_and_restore_never_creates(self):
        class Lost:
            actions = []
            def call(self, family, payload):
                self.actions.append(payload['action']); raise TimeoutError('original ACK absent')
        actor = Lost()
        with self.assertRaises(TimeoutError): native.execute(self.request, control_factory=lambda *_: actor)
        self.assertEqual(actor.actions, ['CREATE'])
        source = {'originalDocument': {'privateText': 'a12-original-native-search-' + INVOCATION,
            'sourceGeneration': GEN, 'version': 1}, 'documentId': native.DOCUMENT, 'index': native.INDEX,
            'sequence': 2, 'primaryTerm': 1, 'originalMtls':
            {key + 'Sha256': 'a' * 64 for key in ('ca', 'adminCert', 'adminKey', 'nodeCert', 'nodeKey')} |
            {'serverLeafSha256': 'b' * 64}}
        self.request['sourceOracle'] = source
        self.invocation['binding'] = {'phase': 'RESTORE', 'generationId': 'q-ffffffffffff'}
        self.invocation['requiredAssertions'] += ['source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed']
        self.context['opensearchNativeMemberName'] = 'q-ffffffffffff-opensearch'
        self.context.update(sourceStoppedResultFile='/mnt/media/p0-v3/ingress-succession/unit/stop.json',
                            sourceStoppedResultSha256='f' * 64, sourceStoppedProofSha256='e' * 64)
        self.put('intent.json', encoded(self.invocation)); self.put('context.json', encoded(self.context))
        restored = self.Actor(self)
        # The restore receipt is a separate owner prerequisite; this fixture checks action selection only.
        with mock.patch.object(native.a, 'startup', return_value={'synthetic': 'not evidence'}):
            native.execute(self.request, control_factory=lambda *_: restored)
        self.assertEqual(restored.actions, ['DOCUMENT', 'HISTORY', 'DENY'])


if __name__ == '__main__': unittest.main()

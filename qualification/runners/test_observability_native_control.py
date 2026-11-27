"""Synthetic unit originals only: no service sockets, signing identity or qualification pass."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import observability_native as native

INVOCATION = 'case-00000000-0000-0000-0000-000000000001'
GENERATION = 'q-0123456789ab'
CLAIM = 'a' * 64


def raw(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def sha(value):
    return hashlib.sha256(value).hexdigest()


class Fixture:
    def __init__(self, root, service='alloy', phase='INSTALL'):
        self.root = root
        self.service = service
        self.phase = phase
        self.calls = []
        self.mutate = lambda wire, result, body: None
        self.denial_mutation = lambda evidence: None
        self.fail = False
        self.tag = None
        self.method = 'GET'
        self.path = '/metrics'
        self.body = None
        self.unauthorized = False
        self.response = b'{"status":"success","data":{"resultType":"streams","result":[]}}'
        self.context = {'nativeTargets': {s: {'targetMemberName': GENERATION + '-v2',
            'targetFingerprint': 'b' * 64, 'processId': 'node' if s == 'node-exporter' else s}
            for s in (('alloy', 'loki') if service == 'alloy' else (service,))}}
        if service == 'node-exporter':
            self.context['nodeTls'] = {key + suffix: value for key, file, digest in (
                ('ca', 'ca.pem', 'c' * 64), ('clientCert', 'admin.pem', 'd' * 64),
                ('clientKey', 'admin-key.pem', 'e' * 64)) for suffix, value in (
                    ('File', '/mnt/media/p0-v3/runtime-deployments/' + GENERATION + '-v2/' + file),
                    ('Sha256', digest))}
            self.context['nodeTls']['serverLeafSha256'] = 'f' * 64
        if phase == 'RESTORE':
            self.context.update(sourceStoppedResultFile='/unit/protected-stop.json',
                sourceStoppedResultSha256='1' * 64, sourceStoppedProofSha256='2' * 64,
                targetIsolationProofSha256='3' * 64)
        self.invocation = {'invocationId': INVOCATION, 'serviceId': service,
            'surface': 'HEADLESS', 'variant': 'NATIVE',
            'binding': {'phase': phase, 'generationId': GENERATION}}
        self.gate = {'mode': 'HOST_NATIVE' if service == 'node-exporter' else 'HOST_NATIVE_WITH_DENIAL_PROBE',
            'client': None if service == 'node-exporter' else {'containerId': '9' * 64, 'pid': 321, 'netnsInode': 654}}
        native.save_bytes(root / 'intent.json', raw(self.invocation))
        native.save_bytes(root / 'context.json', raw(self.context))
        (root / 'owner-native').mkdir(mode=0o700)
        self.request = {'schemaVersion': 1, 'artifactDirectory': str(root),
            'context': self.context, 'invocation': self.invocation}

    def transport(self):
        original = native.private
        def only_case(path, *args, **kwargs):
            if not Path(path).is_relative_to(self.root):
                raise AssertionError('Adapter opened protected generation/credential path')
            return original(path, *args, **kwargs)
        with patch.dict(os.environ, {'P0V3_NATIVE_CASE_CLAIM_SHA256': CLAIM,
                                     'P0V3_CASE_ARTIFACT_DIR': str(self.root)}), \
                patch.object(native, 'NativeCaseControl', return_value=self), \
                patch.object(native, 'private', side_effect=only_case):
            return native.NativeQualificationTransport(self.request)

    def call(self, family, action):
        self.calls.append((family, action))
        if self.fail:
            raise TimeoutError('Synthetic lost ACK; retain attempted identity')
        operation = 'nq-' + sha((INVOCATION + '\n' + self.service + '\n' + self.tag).encode())[:12]
        outbox = '/mnt/media/p0-v3/release-generations/' + GENERATION + '/native-qualification/' + INVOCATION
        process = 'node' if self.service == 'node-exporter' else 'alloy' if self.method == 'POST' else 'loki'
        tls = self.context.get('nodeTls')
        def pin(key):
            return {'path': tls[key + 'File'], 'sha256': tls[key + 'Sha256']} if tls else None
        wire = {'operation': operation, 'generationId': GENERATION, 'targetMemberName': GENERATION + '-v2',
            'targetFingerprint': 'b' * 64, 'invocationId': INVOCATION, 'caseDirectory': str(self.root),
            'caseIntentSha256': sha((self.root / 'intent.json').read_bytes()), 'caseClaimSha256': CLAIM,
            'phase': self.phase, 'serviceId': self.service, 'processId': process, 'method': self.method,
            'path': self.path, 'assertion': ('TLS_CLIENT_DENIAL' if tls else 'PRIVATE_NETWORK_DENIAL')
                if self.unauthorized else 'POSITIVE', 'authorizationMode': 'NONE', 'authorization': None,
            'body': {'path': outbox + '/' + operation + '.body.json', 'sha256': sha(raw(self.body))}
                if self.body is not None else None,
            'ca': pin('ca'), 'clientCert': None if self.unauthorized else pin('clientCert'),
            'clientKey': None if self.unauthorized else pin('clientKey'),
            'originalLeafSha256': tls['serverLeafSha256'] if tls else None,
            'sourceStopped': {'path': self.context['sourceStoppedResultFile'],
                'sha256': self.context['sourceStoppedResultSha256']} if self.phase == 'RESTORE' else None,
            'sourceStoppedProofSha256': self.context.get('sourceStoppedProofSha256'),
            'responseFile': outbox + '/' + operation + '.response'}
        response = self.response
        if self.unauthorized:
            evidence = {'targetContainerId': '8' * 64, 'targetPid': 123, 'targetNetnsInode': 456,
                'caseClaimSha256': CLAIM}
            if tls:
                evidence.update(operationId=operation, path='/metrics', clientCertificateSupplied=False,
                    alertCode='certificate_required', expectedServerLeafSha256=tls['serverLeafSha256'])
            else:
                evidence.update(requestSha256=sha(raw(wire)), qclientContainerId='9' * 64,
                    qclientNetnsInode=654, dropCounterBefore=1, dropCounterAfter=2, connectFailed=True)
            self.denial_mutation(evidence)
            response = raw(evidence)
        result = {'operation': operation, 'invocationId': INVOCATION, 'caseClaimSha256': CLAIM,
            'targetFingerprint': 'b' * 64, 'serviceId': self.service, 'processId': process,
            'targetContainerId': '8' * 64, 'targetPid': 123, 'targetNetnsInode': 456, 'clientPid': 789,
            'requestSha256': sha(raw(wire)), 'status': 0 if self.unauthorized else 204 if self.method == 'POST' else 200,
            'responseKind': ('TLS_ALERT' if tls else 'NETWORK_DENIAL') if self.unauthorized else 'HTTP',
            'serverLeafSha256': tls['serverLeafSha256'] if tls else None,
            'responseFile': wire['responseFile'], 'responseSha256': sha(response)}
        self.mutate(wire, result, response)
        # Recompute raw hashes: the caller must reject semantic tampering even with
        # self-consistent synthetic projection digests.
        result['requestSha256'] = sha(raw(wire))
        projection = {'schemaVersion': 2}
        for field, suffix, content in (('nativeRequest', '.request.json', raw(wire)),
            ('nativeResult', '.result.json', raw(result)), ('response', '.response', response)):
            relative = 'owner-native/' + operation + suffix
            path = self.root / relative
            with open(path, 'xb') as stream:
                stream.write(content)
            path.chmod(0o600)
            projection[field] = {'relativePath': relative, 'sha256': sha(content)}
        return projection

    def invoke(self, client, tag, method='GET', path='/metrics', body=None, unauthorized=False):
        self.tag, self.method, self.path = tag, method, path
        self.body, self.unauthorized = body, unauthorized
        return client.request(self.service, tag, method, path, body, unauthorized)


class ObservabilityNativeControlTest(unittest.TestCase):
    def fixture(self, service='alloy', phase='INSTALL'):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name); root.chmod(0o700)
        return Fixture(root, service, phase)

    def test_fixed_action_wire_has_no_paths_or_privileged_authority(self):
        self.assertEqual(native.private_action('alloy', 'owned-log-readback-7', 'GET', False),
                         {'action': 'READ_LOG', 'attempt': 7})
        for tag in ('owned-log-readback-8', 'owned-log-readback--1', 'owned-log-readback-00', '../anything'):
            with self.assertRaises(ValueError): native.private_action('alloy', tag, 'GET', False)
        with self.assertRaises(ValueError): native.private_action('loki', 'owned-source-log-push', 'POST', False)

    def test_append_empty_ack_and_readback_use_only_case_local_originals(self):
        fixture = self.fixture()
        client = fixture.transport()
        fixture.response = b''
        body = {'streams': [{'stream': {'job': 'p0v3-acceptance', 'run': 'obs-0123456789ab'},
                            'values': [['123456789012345678', 'unit message']]}]}
        # Body semantics are independently checked by owner unit tests; this tests byte binding.
        with patch.object(native, 'private', side_effect=AssertionError('No private file read during transport')):
            self.assertEqual(fixture.invoke(client, 'owned-source-log-push', 'POST', '/loki/api/v1/push', body), (204, None))
            fixture.response = b'{"status":"success","data":{"resultType":"streams","result":[]}}'
            self.assertEqual(fixture.invoke(client, 'owned-log-readback-0', path='/loki/api/v1/query_range?unit=1')[0], 200)
        self.assertEqual(fixture.calls, [('OBSERVABILITY', {'action': 'APPEND_LOG'}),
                                       ('OBSERVABILITY', {'action': 'READ_LOG', 'attempt': 0})])

    def test_changed_dto_or_target_refuses_even_with_matching_raw_hashes(self):
        for field, value in (('path', '/foreign'), ('caseClaimSha256', '0' * 64),
                             ('phase', 'RESTORE'), ('targetFingerprint', '0' * 64)):
            with self.subTest(field=field):
                fixture = self.fixture('node-exporter'); client = fixture.transport()
                fixture.response = b'unit metric\n'
                fixture.mutate = lambda wire, result, body: wire.update({field: value})
                with self.assertRaises(ValueError): fixture.invoke(client, 'original-textfile-scrape')
        fixture = self.fixture('node-exporter'); client = fixture.transport()
        fixture.mutate = lambda wire, result, body: result.update(targetPid=True)
        with self.assertRaises(ValueError): fixture.invoke(client, 'original-textfile-scrape')

    def test_restore_never_appends_and_does_not_open_stop_or_credentials(self):
        fixture = self.fixture('node-exporter', 'RESTORE'); client = fixture.transport()
        fixture.response = b'unit metric\n'
        with patch.object(native, 'private', side_effect=AssertionError('No credential or stop-file read')):
            self.assertEqual(fixture.invoke(client, 'original-textfile-scrape'), (200, 'unit metric\n'))
        other = self.fixture('alloy', 'RESTORE'); client = other.transport()
        with self.assertRaises(ValueError): other.invoke(client, 'owned-source-log-push', 'POST', '/loki/api/v1/push', {})
        self.assertEqual(other.calls, [])

    def test_denials_bind_separate_gate_client_counters_and_original_tls_operation(self):
        fixture = self.fixture('loki'); client = fixture.transport()
        self.assertEqual(fixture.invoke(client, 'unprivileged-network-denial',
            path='/loki/api/v1/query_range?unit=1', unauthorized=True)[0], 0)
        for field, value in (('qclientContainerId', '0' * 64), ('qclientNetnsInode', 456),
            ('dropCounterAfter', 1), ('connectFailed', False), ('requestSha256', '0' * 64)):
            with self.subTest(field=field):
                fixture = self.fixture('loki'); client = fixture.transport()
                fixture.denial_mutation = lambda evidence: evidence.update({field: value})
                with self.assertRaises(ValueError): fixture.invoke(client, 'unprivileged-network-denial',
                    path='/loki/api/v1/query_range?unit=1', unauthorized=True)
        fixture = self.fixture('node-exporter'); client = fixture.transport()
        self.assertEqual(fixture.invoke(client, 'foreign-client-mtls-denial', unauthorized=True)[0], 0)
        fixture = self.fixture('node-exporter'); client = fixture.transport()
        fixture.denial_mutation = lambda evidence: evidence.update(operationId='nq-' + '0' * 12)
        with self.assertRaises(ValueError): fixture.invoke(client, 'foreign-client-mtls-denial', unauthorized=True)

    def test_lost_ack_does_not_trigger_cli_fallback_or_second_request(self):
        fixture = self.fixture('node-exporter'); client = fixture.transport(); fixture.fail = True
        with self.assertRaises(TimeoutError): fixture.invoke(client, 'original-textfile-scrape')
        self.assertEqual(len(fixture.calls), 1)
        self.assertNotIn('subprocess', native.__dict__)

    def test_all_transitive_importers_pin_shared_transport_and_public_modes_remain_external(self):
        manifest = json.loads((Path(__file__).parent.parent / 'cases/manifest.json').read_bytes())
        products = native.PRODUCTS
        cases = [c for c in manifest['cases'] if c['serviceId'] in products and c['surface'] == 'HEADLESS']
        self.assertEqual(len(cases), 6)
        for case in cases:
            self.assertTrue({'runners/observability_native.py', 'runners/native_control.py',
                             'runners/native_projection.py'}.issubset(case['runnerFiles']))
        self.assertEqual(native.PUBLIC, {'grafana', 'prometheus', 'alertmanager'})


if __name__ == '__main__':
    unittest.main()

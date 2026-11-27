"""Pure fault tests for the durable original Alertmanager silence contract.

Core alone runs these tests; this module performs no HTTP, Podman or VM effects.
"""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timedelta, timezone


MODULE = Path(__file__).with_name('alertmanager-native.py')
spec = importlib.util.spec_from_file_location('alertmanager_durable_source', MODULE)
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)


class ReadOnlyAlertmanager:
    def __init__(self, row):
        self.row = row
        self.calls = []

    def request(self, service, tag, method, path, body=None, unauthorized=False):
        self.calls.append((service, tag, method, path, body, unauthorized))
        if tag == 'private-config':
            return 200, {'config': {'original': 'route:\n  receiver: private-inert\n'
                    'receivers:\n  - name: private-inert\n'}}
        if tag == 'restored-original-silence-readback':
            return 200, self.row
        if tag == 'unprivileged-alert-write-denial':
            return 403, {}
        raise AssertionError('RESTORE attempted an unselected native request')


class DurableAlertmanagerSourceTest(unittest.TestCase):
    def oracle(self):
        now = datetime.now(timezone.utc)
        start = (now - timedelta(minutes=1)).isoformat()
        end = (now + timedelta(days=30)).isoformat()
        original = {'kind': 'alertmanager-original-durable-silence',
            'sourceGenerationId': 'q-123456abcdef',
            'labels': {'alertname': 'P0SyntheticAcceptance', 'scope': 'synthetic-only',
                       'case': '0123456789abcdef'},
            'fingerprint': 'abcdef0123456789', 'configSha256': source.hashlib.sha256(
                b'route:\n  receiver: private-inert\nreceivers:\n  - name: private-inert\n').hexdigest(),
            'startedAt': start, 'resolvedAt': now.isoformat(), 'receiver': 'private-inert',
            'silenceId': '12345678-1234-1234-1234-123456789abc',
            'silenceStartedAt': start, 'silenceEndsAt': end,
            'silenceCreatedBy': 'p0v3-qualification',
            'silenceComment': 'Original private synthetic-only qualification 0123456789abcdef',
            'silenceMatchers': [{'name': 'case', 'value': '0123456789abcdef',
                                 'isRegex': False, 'isEqual': True}]}
        row = {'id': original['silenceId'], 'status': {'state': 'active'},
               'startsAt': start, 'endsAt': end,
               'createdBy': original['silenceCreatedBy'],
               'comment': original['silenceComment'], 'matchers': original['silenceMatchers']}
        return original, row

    def restore(self, oracle, row, bad_original=False):
        with tempfile.TemporaryDirectory() as name:
            parent = Path(name)
            parent.chmod(0o700)
            root = parent / 'restore'; root.mkdir(mode=0o700)
            proofs = root / 'owner-proofs'; proofs.mkdir(mode=0o700)
            prior = parent / 'install'; prior.mkdir(mode=0o700)
            prior = prior / 'alertmanager--workflow--headless--native'; prior.mkdir(mode=0o700)
            candidate = {'sha256': 'c' * 64}
            installed = {'trialId': 'trial-original', 'generationId': oracle['sourceGenerationId'],
                         'phase': 'INSTALL', 'candidate': candidate}
            target = {'trialId': 'trial-original', 'generationId': 'q-fedcba654321',
                      'phase': 'RESTORE', 'candidate': candidate}
            required = ['alert-delivery','alert-resolution','durable-silence-readback','authorization-denial']
            original_invocation = {'serviceId': 'alertmanager', 'surface': 'HEADLESS',
                'variant': 'NATIVE', 'journey': 'workflow', 'invocationId': 'case-original',
                'binding': installed, 'requiredAssertions': required}
            source.emit(prior / 'intent.json', original_invocation)
            original_sha = source.emit(prior / 'oracle.json', oracle)
            source.emit(proofs / 'source-oracle.json', oracle)
            artifacts = {'oracle.json': original_sha}
            for filename, payload in {
                'alert-open.intent.json': {'schemaVersion': 1, 'labels': oracle['labels'],
                                           'postedBodySha256': '1' * 64},
                'alert-resolve.intent.json': {'schemaVersion': 1, 'fingerprint': oracle['fingerprint'],
                                              'bodySha256': '2' * 64},
                'silence-create.intent.json': {'schemaVersion': 1, 'sourceFingerprint': oracle['fingerprint'],
                                               'bodySha256': '3' * 64},
                'alertmanager-original-proof.json': {'phase': 'INSTALL',
                    'sourceGenerationId': oracle['sourceGenerationId'],
                    'originalAlertFingerprint': oracle['fingerprint'],
                    'silenceId': oracle['silenceId'], 'configSha256': oracle['configSha256']},
            }.items():
                artifacts[filename] = source.emit(prior / filename, payload)
            observed = {'schemaVersion': 2, 'invocationId': original_invocation['invocationId'],
                'serviceId': 'alertmanager', 'surface': 'HEADLESS', 'variant': 'NATIVE',
                'phase': 'INSTALL', 'generationId': oracle['sourceGenerationId'],
                'assertions': {name: name != 'alert-resolution' or not bad_original for name in required},
                'artifacts': artifacts}
            observation_sha = source.emit(prior / 'native-result.json', observed)
            source.emit(prior / 'result.json', {'invocation': original_invocation,
                'passed': True, 'finished': True, 'exitCode': 0,
                'observationSha256': observation_sha, 'artifactHashes': artifacts})
            request = {'schemaVersion': 1, 'artifactDirectory': str(root),
                'invocation': {'serviceId': 'alertmanager', 'surface': 'HEADLESS',
                    'variant': 'NATIVE', 'invocationId': 'case-123456789abc',
                    'binding': target,
                    'requiredAssertions': ['original-alert-delivery-proof',
                        'original-alert-resolution-proof','alert-delivery','alert-resolution',
                        'durable-silence-readback','authorization-denial','source-oracle-readback',
                        'restore-isolation','bootstrap-not-replayed']},
                'context': {'bootstrapReplayed': False, 'targetIsolationProofSha256': 'a' * 64,
                            'sourceInvocation': str(prior / 'intent.json'),
                            'sourceObservation': str(prior / 'native-result.json'),
                            'sourceOracleFile': str(proofs / 'source-oracle.json'),
                            'sourceOracleFileSha256': original_sha},
                'sourceOracle': oracle}
            client = ReadOnlyAlertmanager(row)
            result = source.workflow(request, client)
            self.assertEqual(result['oracle'], oracle)
            self.assertEqual([call[2] for call in client.calls], ['GET', 'GET', 'GET'])
            self.assertEqual(client.calls[1][3], '/api/v2/silence/' + oracle['silenceId'])
            self.assertTrue(result['assertions']['alert-delivery'])
            self.assertTrue(result['assertions']['alert-resolution'])
            self.assertFalse(any(call[2] == 'POST' for call in client.calls))

    def test_same_silence_survives_without_original_alert_replay(self):
        oracle, row = self.oracle()
        self.restore(oracle, row)

    def test_new_or_changed_silence_is_not_original(self):
        oracle, row = self.oracle()
        for field, value in [('id', '00000000-1234-1234-1234-123456789abc'),
                             ('matchers', [{'name': 'case', 'value': 'other',
                                            'isRegex': False, 'isEqual': True}]),
                             ('status', {'state': 'expired'})]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.restore(oracle, dict(row, **{field: value}))

    def test_incomplete_original_resolution_cannot_be_carried_as_restored_delivery(self):
        oracle, row = self.oracle()
        with self.assertRaises(ValueError):
            self.restore(oracle, row, bad_original=True)

    def test_untrusted_oracle_never_reconstitutes_source_alert(self):
        oracle, row = self.oracle()
        oracle['kind'] = 'alertmanager-original-synthetic'
        with self.assertRaises(ValueError):
            self.restore(oracle, row)


if __name__ == '__main__':
    unittest.main()

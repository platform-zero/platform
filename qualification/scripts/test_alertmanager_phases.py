"""Source-only Alertmanager phase contracts; no native calls or real credentials."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

RUNNERS = Path(__file__).resolve().parents[1] / 'runners'


def load(filename):
    spec = importlib.util.spec_from_file_location(filename.replace('-', '_').replace('.', '_'), RUNNERS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


native = load('alertmanager-native.py')


class AlertmanagerPhaseTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'artifacts'
        self.root.mkdir(mode=0o700)
        self.invocation = {'serviceId': 'alertmanager', 'surface': 'HEADLESS', 'variant': 'NATIVE',
                           'invocationId': 'source-install', 'binding': {'phase': 'INSTALL',
                           'generationId': 'q-123456789abc'}, 'requiredAssertions': [
                           'alert-delivery', 'alert-resolution', 'durable-silence-readback',
                           'authorization-denial']}
        self.request = {'schemaVersion': 1, 'invocation': self.invocation,
                        'context': {'receivers': ['private-inert']},
                        'artifactDirectory': str(self.root), 'sourceOracle': None}

    def test_install_journals_each_write_before_one_request_and_reads_persisted_silence(self):
        root = self.root
        class Client:
            def __init__(self):
                self.actions = []
            def request(self, service, tag, method, path, body=None, unauthorized=False):
                self.actions.append((tag, method, unauthorized))
                if method == 'POST' and not unauthorized:
                    intent = {'alert-open': 'alert-open.intent.json',
                              'alert-resolve': 'alert-resolve.intent.json',
                              'silence-create': 'silence-create.intent.json'}[tag]
                    assert (root / intent).exists(), 'effect without retained local intent'
                if tag == 'private-config':
                    return 200, {'config': {'original': 'route:\n  receiver: private-inert\n'}}
                if tag == 'alert-baseline': return 200, []
                if tag == 'alert-open':
                    self.labels = body[0]['labels']; return 200, None
                if tag == 'alert-observe': return 200, [{'labels': self.labels, 'fingerprint': 'a' * 16}]
                if tag == 'alert-resolve': return 200, None
                if tag.startswith('alert-resolved-readback'): return 200, []
                if tag == 'silence-create':
                    self.silence = body; return 200, {'silenceID': 'a' * 8 + '-' + '-'.join(['b' * 4] * 3) + '-' + 'c' * 12}
                if tag == 'original-silence-readback':
                    return 200, dict(self.silence, id='a' * 8 + '-' + '-'.join(['b' * 4] * 3) + '-' + 'c' * 12,
                                     status={'state': 'active'})
                if tag == 'unprivileged-alert-write-denial': return 403, None
                raise AssertionError('unexpected action ' + tag)
        client = Client()
        result = native.workflow(self.request, client)
        self.assertEqual({'alert-open', 'alert-resolve', 'silence-create'},
                         {tag for tag, method, unauthorized in client.actions if method == 'POST' and not unauthorized})
        self.assertEqual('alertmanager-original-durable-silence', result['oracle']['kind'])
        self.assertTrue(all(result['assertions'].values()))
        self.assertEqual({'alert-open.intent.json', 'alert-resolve.intent.json',
                          'silence-create.intent.json', 'alertmanager-original-proof.json'},
                         set(result['artifacts']))
        for name, sha in result['artifacts'].items():
            self.assertEqual(sha, native.hashlib.sha256((root / name).read_bytes()).hexdigest())
        with self.assertRaises(FileExistsError):
            native.workflow(self.request, Client())  # no replay of uncertain original effects

    def test_restore_requires_completed_original_predecessor_before_network_write(self):
        self.invocation['binding'] = {'phase': 'RESTORE', 'generationId': 'q-abcdef123456'}
        self.invocation['requiredAssertions'] += ['original-alert-delivery-proof',
            'original-alert-resolution-proof', 'source-oracle-readback', 'restore-isolation',
            'bootstrap-not-replayed']
        self.request['context'] = {'bootstrapReplayed': False, 'targetIsolationProofSha256': 'b' * 64}
        self.request['sourceOracle'] = {'kind': 'alertmanager-original-durable-silence',
            'sourceGenerationId': 'q-123456789abc', 'receiver': 'private-inert',
            'configSha256': native.hashlib.sha256(b'route:\n  receiver: private-inert\n').hexdigest(),
            'fingerprint': 'a' * 16, 'labels': {'alertname': 'P0SyntheticAcceptance',
                'scope': 'synthetic-only', 'case': 'a' * 16},
            'silenceMatchers': [{'name': 'case', 'value': 'a' * 16, 'isRegex': False, 'isEqual': True}],
            'silenceCreatedBy': 'p0v3-qualification',
            'silenceComment': 'Original private synthetic-only qualification ' + 'a' * 16,
            'silenceId': 'a' * 8 + '-' + '-'.join(['b' * 4] * 3) + '-' + 'c' * 12,
            'startedAt': '2026-01-01T00:00:00Z', 'resolvedAt': '2026-01-01T00:00:01Z',
            'silenceStartedAt': '2026-01-01T00:00:00Z', 'silenceEndsAt': '2027-01-01T00:00:00Z'}
        class Client:
            def __init__(self): self.actions = []
            def request(self, service, tag, method, path, body=None, unauthorized=False):
                self.actions.append((tag, method))
                if tag == 'private-config': return 200, {'config': {'original': 'route:\n  receiver: private-inert\n'}}
                raise AssertionError('unexpected request')
        client = Client()
        with self.assertRaises((ValueError, KeyError)):
            native.workflow(self.request, client)
        self.assertEqual([('private-config', 'GET')], client.actions)
        self.assertFalse(list(self.root.iterdir()))


if __name__ == '__main__':
    unittest.main()

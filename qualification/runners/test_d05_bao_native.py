"""Unexecuted source regression: native Bao intent, original KV readback and scope denial."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location('d05_bao_native', Path(__file__).with_name('openbao-native.py'))
bao = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bao)


class NativeBaoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.root.chmod(0o700)
        bundle = {'request': {'id': 'q-111111111111'}}
        self.bundle = self.root / 'bundle'
        self.bundle.write_text(json.dumps(bundle)); self.bundle.chmod(0o600)
        self.token = self.root / 'scoped'
        self.token.write_text('scoped-custody-token'); self.token.chmod(0o600)
        self.journal = self.root / 'journal'
        self.original_generation = 'q-111111111111'
        self.binding = {'generation': self.original_generation, 'clusterId': 'cluster-original',
                        'endpoint': 'https://bao:8200', 'leafSha256': 'a' * 64}
        self.write_journal()
        self.store = {}
        self.calls = []

    def write_journal(self, root_retired=True):
        self.journal.unlink(missing_ok=True)
        entries = [('bao-initialize', {'generation': self.original_generation, 'threshold': 2, 'shares': 3}),
                   ('bao-install-unseal', {'recovery': {'generation': self.original_generation,
                                                       'clusterId': self.binding['clusterId']}}),
                   ('bao-bootstrap-keykeeper', {'generation': self.original_generation,
                                                'clusterId': self.binding['clusterId']})]
        if root_retired:
            entries.append(('bao-root-retirement', {'clusterId': self.binding['clusterId'], 'accessorSha256': 'b' * 64}))
        entries.append(('bao-recovery-unseal', {'recovery': {'generation': self.binding['generation'],
                                                            'clusterId': self.binding['clusterId']}}))
        if self.binding['generation'] != self.original_generation:
            entries.append(('bao-recover-keykeeper-issuer', {'generation': self.binding['generation'],
                'sourceGeneration': self.original_generation, 'clusterId': self.binding['clusterId'],
                'sourceRecoveryCustodySha256': 'c' * 64}))
        head = '0' * 64
        lines = []
        for index, (action, detail) in enumerate(entries):
            for phase in ('intent', 'complete'):
                record = {'sequence': len(lines), 'previous': head, 'operation': 'operation-' + str(index),
                          'phase': phase, 'binding': {'action': action, **detail}}
                head = bao.digest(json.dumps(record, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode())
                record['sha256'] = head
                lines.append(json.dumps(record, sort_keys=True, separators=(',', ':')))
        self.journal.write_text('\n'.join(lines) + '\n'); self.journal.chmod(0o600)

    def request(self, phase, oracle=None):
        assertions = {'authorization-denial', 'ordinary-boot-sealed', 'recovery-unseal-binding',
                      'root-retirement', 'scoped-access', 'threshold-unseal'}
        if phase == 'RESTORE':
            assertions |= {'source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed'}
        return {'invocation': {'serviceId': 'openbao', 'surface': 'HEADLESS', 'variant': 'NATIVE', 'journey': 'workflow',
                               'invocationId': 'invocation-1', 'requiredAssertions': sorted(assertions),
                               'binding': {'phase': phase, 'generationId': self.binding['generation']}},
                'context': {'endpoint': {'origin': 'https://bao:8200', 'leafSha256': 'a' * 64},
                            'unsealJournalFile': str(self.journal), 'unsealBinding': self.binding,
                            'scopedTokenFile': str(self.token), 'sourceBundleFile': str(self.bundle),
                            'sourceBundleSha256': bao.digest(self.bundle.read_bytes()),
                            'originalRecoveryCustodySha256': 'c' * 64}, 'sourceOracle': oracle}

    def factory(self, _endpoint):
        outer = self
        class FakeBao:
            calls = outer.calls
            def call(self, method, path, token=None, body=None, status=200):
                outer.calls.append((method, path, token, body, status))
                if path == '/v1/sys/seal-status':
                    return {'initialized': True, 'sealed': False, 'cluster_id': outer.binding['clusterId'],
                            'type': 'shamir', 't': 2}
                if path == '/v1/auth/token/lookup-self':
                    return {'data': {'policies': ['keykeeper'], 'ttl': 120, 'accessor': 'original', 'orphan': True}}
                if path == '/v1/keykeeper/metadata/qualification-forbidden':
                    if status == 403: return {}
                    raise AssertionError('Missing anonymous denial')
                if path.startswith('/v1/keykeeper/data/'):
                    if method == 'POST':
                        outer.store[path] = body['data']['value']; return {}
                    return {'data': {'metadata': {'version': 1}, 'data': {'value': outer.store[path]}}}
                raise AssertionError('Foreign Bao call')
        return FakeBao()

    def test_original_encrypted_value_is_read_without_restore_write(self):
        assertions, oracle, _ = bao.execute(self.request('INSTALL'), self.factory)
        self.assertTrue(all(assertions.values()))
        self.assertEqual(1, len([c for c in self.calls if c[0] == 'POST']))
        self.calls.clear()
        self.binding['generation'] = 'q-222222222222'
        self.write_journal()
        original = self.request('RESTORE', oracle)
        original['context']['originalSourceBundleSha256'] = oracle['sourceBundleSha256']
        checks = []
        assertions, observed, _ = bao.execute(original, self.factory,
                                               lambda context, invocation, source: checks.append(source) or
                                               {'restore-isolation': True, 'bootstrap-not-replayed': True})
        self.assertEqual(oracle, observed)
        self.assertEqual([oracle], checks)
        self.assertTrue(assertions['source-oracle-readback'])
        self.assertFalse(any(method == 'POST' for method, *_ in self.calls))

    def test_root_or_threshold_custody_absent_refuses_before_effect(self):
        self.write_journal(root_retired=False)
        with self.assertRaises(RuntimeError):
            bao.execute(self.request('INSTALL'), self.factory)
        self.assertFalse(any(method == 'POST' for method, *_ in self.calls))

    def test_unfinished_native_custody_intent_never_counts_as_success(self):
        rows = self.journal.read_text().splitlines()
        self.journal.write_text('\n'.join(rows[:-1]) + '\n')
        with self.assertRaises(RuntimeError):
            bao.execute(self.request('INSTALL'), self.factory)
        self.assertFalse(any(method == 'POST' for method, *_ in self.calls))

    def test_foreign_cluster_bad_scope_missing_isolation_and_replay_refuse(self):
        request = self.request('INSTALL')
        request['context']['unsealBinding'] = {**self.binding, 'clusterId': 'foreign'}
        with self.assertRaises(RuntimeError):
            bao.execute(request, self.factory)
        self.assertFalse(any(method == 'POST' for method, *_ in self.calls))
        self.binding['generation'] = 'q-222222222222'
        self.write_journal()
        with self.assertRaises(RuntimeError):
            bao.execute(self.request('RESTORE', {'schemaVersion': 1, 'generationId': 'q-111111111111',
                                                 'clusterId': self.binding['clusterId'], 'key': 'qualified-' + 'a' * 24,
                                                 'valueSha256': 'b' * 64}), self.factory, lambda *_: {})
        marker = self.root / 'durable-intent'
        bao.persist(marker, {'intent': 'attempted'})
        with self.assertRaises(FileExistsError):
            bao.persist(marker, {'intent': 'replay'})


if __name__ == '__main__':
    unittest.main()

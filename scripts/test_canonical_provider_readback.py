import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
from canonical_provider_readback import verify_provider


class CanonicalProviderReadbackTest(unittest.TestCase):
    name = 'q-abcdef123456-canonical-core'

    def observed(self):
        def member(networks):
            return {'NetworkSettings': {'Networks': {'p0v3-live-' + self.name + '-' + n: {'IPAddress': '10.89.0.2'} for n in networks}}}
        return [member(['planka-web', 'planka-data']), member(['net', 'db-admin', 'planka-data']), member(['net'])]

    def test_checks_are_native_and_do_not_provision(self):
        results = [subprocess.CompletedProcess([], 0, json.dumps(self.observed()), ''),
                   subprocess.CompletedProcess([], 0, '{"unitFixture": true}', '')]
        with patch('canonical_provider_readback.subprocess.run', side_effect=results) as run:
            self.assertEqual({'unitFixture': True}, verify_provider(self.name, ['dedicated-podman'], {}))
            script = run.call_args.kwargs['input']
            for required in ('pg_stat_ssl', 'rolcanlogin', 'rejectUnauthorized: true', "['42501']", "['28000']", 'net.connect'):
                self.assertIn(required, script)
            self.assertNotIn('PASSWORD', script)
            self.assertEqual(['exec', '-i', 'p0v3-live-' + self.name + '-planka', 'node'], run.call_args.args[0][1:])

    def test_foreign_names_rejected_before_command(self):
        with patch('canonical_provider_readback.subprocess.run') as run:
            for name in ('foundation-r3', '../foreign', 'q-abcdef123456-planka'):
                with self.assertRaises(AssertionError): verify_provider(name, [], {})
            run.assert_not_called()

    def test_unexpected_network_stops_before_client(self):
        observed = self.observed()
        observed[0]['NetworkSettings']['Networks']['foreign'] = {'IPAddress': '10.89.0.3'}
        with patch('canonical_provider_readback.subprocess.run', return_value=subprocess.CompletedProcess([], 0, json.dumps(observed), '')) as run:
            with self.assertRaises(AssertionError): verify_provider(self.name, [], {})
            self.assertEqual(1, run.call_count)

    def test_failed_inspect_or_native_client_cannot_pass(self):
        for results in ([subprocess.CompletedProcess([], 1, '', '')], [subprocess.CompletedProcess([], 0, json.dumps(self.observed()), ''), subprocess.CompletedProcess([], 1, '', '')]):
            with patch('canonical_provider_readback.subprocess.run', side_effect=results):
                with self.assertRaises(AssertionError): verify_provider(self.name, [], {})

    def test_optimized_execution_refused(self):
        module = Path(__file__).with_name('canonical_provider_readback.py')
        result = subprocess.run([sys.executable, '-O', str(module)], capture_output=True, text=True)
        self.assertNotEqual(0, result.returncode)
        self.assertIn('Optimized Python refused before imports or effects', result.stderr)


class CanonicalProviderAdapterSourceTest(unittest.TestCase):
    """No live provider calls: test the invocation/oracle and authorization branches by injection."""

    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[1] / 'qualification/runners/provider_native.py'
        loader = importlib.util.spec_from_file_location('provider_native_source_unit', path)
        cls.adapter = importlib.util.module_from_spec(loader)
        loader.loader.exec_module(cls.adapter)

    def test_exact_native_assertions_and_source_oracle_denials(self):
        adapter = self.adapter
        expected = {
            'postgres': {'cross-database-denial', 'transaction-commit', 'transaction-rollback', 'authorization-denial'},
            'mariadb': {'cross-schema-denial', 'transaction-commit', 'transaction-rollback', 'authorization-denial'},
            'valkey': {'acl-denial', 'queue-lifecycle', 'durable-data', 'authorization-denial'},
            'memcached': {'ephemeral-restart-contract', 'native-cache', 'authorization-denial'},
            'ntfy': {'authenticated-delivery', 'historical-message', 'expiry-semantics', 'authorization-denial'},
        }
        self.assertEqual(expected, adapter.ASSERTIONS)
        for target in expected:
            with self.assertRaises(ValueError):
                adapter.journey(target, 'install-original', 'RESTORE', None, None)
            with self.assertRaises(ValueError):
                adapter.journey(target, 'install-original', 'INSTALL', {'provider': target}, None)
        with self.assertRaises(ValueError):
            adapter.journey('unapproved', 'install-original', 'INSTALL', None, None)
        self.assertTrue(adapter.RESTORE_ASSERTIONS.issuperset({'source-oracle-readback', 'restore-isolation',
                                                                'bootstrap-not-replayed'}))

    def test_native_invocation_rejects_wrong_phase_assertions_and_surface_before_backend(self):
        a = self.adapter
        invocation = {'serviceId': 'postgres', 'surface': 'HEADLESS', 'variant': 'NATIVE',
                      'invocationId': 'original-1', 'binding': {'phase': 'INSTALL'},
                      'requiredAssertions': sorted(a.ASSERTIONS['postgres'])}
        request = {'schemaVersion': 1, 'invocation': invocation, 'context': {},
                   'artifactDirectory': '/unreachable', 'sourceOracle': None}
        with self.assertRaisesRegex(AssertionError, 'backend must not run'):
            a.execute(request, 'postgres', backend_factory=lambda *_: self.fail('backend must not run'))
        for wrong in (dict(invocation, surface='ANDROID'), dict(invocation, variant='API34'),
                      dict(invocation, requiredAssertions=['transaction-commit']),
                      dict(invocation, binding={'phase': 'UPDATE'})):
            with self.assertRaises(ValueError):
                a.execute(dict(request, invocation=wrong), 'postgres',
                          backend_factory=lambda *_: self.fail('backend must not run'))

    def test_postgres_restore_reads_original_oracle_and_never_recreates_fixture(self):
        adapter = self.adapter
        original = 'original-invocation'
        source = {'provider': 'postgres', 'fixture': 'q_' + adapter.digest(original.encode())[:24],
                  'value': adapter.digest(('synthetic:' + original).encode())}
        seen = []
        class ReadOnlyBackend:
            context = {'deniedDatabase': 'postgres', 'database': 'qualification'}
            def sql(self, statement, database=None, allow_failure=False):
                seen.append((statement, database))
                if statement.startswith('SELECT value'):
                    return subprocess.CompletedProcess([], 0, source['value'] + '\n1\n', '')
                if database == 'postgres' or statement.startswith('CREATE ROLE'):
                    return subprocess.CompletedProcess([], 1, '', 'ERROR: 42501')
                raise AssertionError('restore attempted an unexpected SQL effect')
        self.assertEqual(source, adapter.journey('postgres', 'different-restored-invocation',
                                                 'RESTORE', source, ReadOnlyBackend()))
        self.assertEqual(3, len(seen))
        self.assertFalse(any('CREATE TABLE' in text or 'INSERT INTO' in text for text, _ in seen))
        with self.assertRaises(ValueError):
            adapter.journey('postgres', 'different-restored-invocation', 'RESTORE',
                            dict(source, fixture='q_unknown'), ReadOnlyBackend())

    def test_lost_ack_never_retries_a_provider_write(self):
        count = []
        class LostAcknowledgement:
            context = {'deniedDatabase': 'postgres', 'database': 'qualification'}
            def sql(self, statement, *args, **kwargs):
                count.append(statement)
                raise TimeoutError('commit uncertain')
        with self.assertRaises(TimeoutError):
            self.adapter.journey('postgres', 'original-1', 'INSTALL', None, LostAcknowledgement())
        self.assertEqual(1, len(count))
        self.assertIn('CREATE TABLE', count[0])

    def test_restored_notification_requires_scoped_original_sni_bridge_before_network(self):
        adapter = self.adapter
        backend = object.__new__(adapter.ProviderBackend)
        backend.context = {'origin': 'https://notify.datamancy.net/', 'caFile': '/private/ca.pem'}
        backend.invocation = {'binding': {'phase': 'RESTORE'}}
        backend.target = 'ntfy'
        with patch.object(adapter, 'private', return_value=b'fake-ca'), \
                patch.object(adapter.ssl, 'create_default_context', return_value=object()), \
                patch.object(adapter.urllib.request, 'build_opener') as opener:
            with self.assertRaises(ValueError):
                backend.notification('events-test', anonymous=True)
            backend.context['bridge'] = {'originalHost': 'notify.datamancy.net', 'address': '127.0.0.1',
                                         'port': 443, 'caFile': '/private/ca.pem', 'clientNetwork': 'ntfy-web',
                                         'sourceStoppedProofSha256': '1' * 64,
                                         'targetIsolationProofSha256': '2' * 64}
            with self.assertRaises(ValueError):
                backend.notification('events-test', anonymous=True)
            opener.assert_not_called()

    def test_optimized_provider_and_client_entrypoints_refuse_before_effects(self):
        runners = Path(__file__).resolve().parents[1] / 'qualification/runners'
        for name in ('provider_native.py', 'postgres-native.py', 'mariadb-native.py',
                     'valkey-native.py', 'memcached-native.py', 'ntfy-native.py'):
            with self.subTest(name=name):
                result = subprocess.run([sys.executable, '-O', str(runners / name)],
                                        capture_output=True, text=True, timeout=10)
                self.assertNotEqual(0, result.returncode)
                expected = ('Optimized Python refused before effects' if name == 'ntfy-native.py'
                            else 'Optimized Python refused before imports or effects')
                self.assertEqual(expected, result.stderr.strip())

    def test_private_inputs_reject_symlink_mode_or_truncated_data(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input'
            path.write_bytes(b'original-state')
            path.chmod(0o600)
            self.assertEqual(b'original-state', self.adapter.private(path))
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                self.adapter.private(path)
            path.chmod(0o600)
            alias = Path(directory) / 'alias'
            alias.symlink_to(path)
            with self.assertRaises(ValueError):
                self.adapter.private(alias)


if __name__ == '__main__':
    unittest.main()

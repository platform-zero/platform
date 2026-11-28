"""Offline semantic adapter units; subprocesses and all service protocols are mocked."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

PATH = Path(__file__).resolve().parent.parent / 'runners' / 'provider_native.py'
SPEC = importlib.util.spec_from_file_location('provider_native', PATH)
p = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(p)


def result(output='', code=0, error=''):
    return subprocess.CompletedProcess([], code, output, error)


class ProviderAdapterTest(unittest.TestCase):
    invocation = 'invocation_unit_01'

    def oracle(self, target):
        return {'provider': target, 'fixture': 'q_' + p.digest(self.invocation.encode())[:24],
                'value': p.digest(('synthetic:' + self.invocation).encode())}

    def memcached_backend(self):
        process = {'id': 'memcached', 'networks': ['memcache-data']}
        backend = Mock(process=process)
        backend.spec = {'processes': [process, {'id': 'other', 'networks': ['other-data']}]}
        return backend

    def test_sql_commit_rollback_and_actual_authorization_denial(self):
        for target, error in [('postgres', 'ERROR: 42501'), ('mariadb', 'ERROR 1044 (42000)')]:
            backend = Mock(context={'database': 'allowed', 'deniedDatabase': 'forbidden'})
            oracle = self.oracle(target)
            admin = result(code=1, error='ERROR 1227 (42000)' if target == 'mariadb' else 'ERROR: 42501')
            reads = [result(oracle['value'] + '\n1\n'), result(code=1, error=error), admin]
            backend.sql.side_effect = [result(), *reads]
            self.assertEqual(oracle, p.journey(target, self.invocation, 'INSTALL', None, backend))
            written = backend.sql.call_args_list[0].args[0]
            for text in ('CREATE TABLE q_', 'BEGIN;', 'COMMIT;', 'ROLLBACK;', "'rolled-back'"):
                self.assertIn(text, written)
            self.assertEqual(('SELECT 1;\n', 'forbidden', True), backend.sql.call_args_list[-2].args)
            administrative_probe = backend.sql.call_args_list[-1]
            self.assertEqual(administrative_probe.kwargs, {'allow_failure': True})
            self.assertTrue(administrative_probe.args[0].startswith('CREATE ROLE ' if target == 'postgres' else 'CREATE USER '))
            restored = Mock(context=backend.context)
            restored.sql.side_effect = reads
            self.assertEqual(oracle, p.journey(target, 'different_restore_invocation', 'RESTORE', oracle, restored))
            # RESTORE repeats only the reads and the two required denial probes, never a data write.
            self.assertEqual(restored.sql.call_args_list, backend.sql.call_args_list[1:])
            for wrong in (result(), result(code=1, error='network unavailable')):
                restored.sql.side_effect = [*reads[:2], wrong]
                with self.assertRaisesRegex(ValueError, 'administration privilege'):
                    p.journey(target, 'restore', 'RESTORE', oracle, restored)

    def test_sql_failed_effect_is_not_retried_and_rollback_or_wrong_denial_never_passes(self):
        backend = Mock(context={'database': 'allowed', 'deniedDatabase': 'forbidden'})
        backend.sql.side_effect = TimeoutError('uncertain')
        with self.assertRaises(TimeoutError):
            p.journey('postgres', self.invocation, 'INSTALL', None, backend)
        self.assertEqual(1, backend.sql.call_count)
        oracle = self.oracle('postgres')
        for rows, denial in [(oracle['value'] + '\n2\n', result(code=1, error='42501')),
                             (oracle['value'] + '\n1\n', result(code=1, error='network unavailable')),
                             (oracle['value'] + '\n1\n', result('1\n'))]:
            backend.sql.reset_mock()
            backend.sql.side_effect = [result(rows), denial]
            with self.assertRaises(ValueError):
                p.journey('postgres', self.invocation, 'RESTORE', oracle, backend)

    def test_valkey_durable_acl_and_consumed_queue_have_independent_observations(self):
        oracle = self.oracle('valkey')
        backend = Mock()
        backend.cache.side_effect = [result('OK\n'), result('1\n'), result(oracle['value'] + '\n'),
                                    result(oracle['value'] + '\n'), result('-1\n'), result('0\n'), result('NOPERM denied\n'),
                                    result('NOPERM admin\n')]
        self.assertEqual(oracle, p.journey('valkey', self.invocation, 'INSTALL', None, backend))
        self.assertEqual(('SET', 'app:' + oracle['fixture'], oracle['value'], 'NX'), backend.cache.call_args_list[0].args)
        restored = Mock()
        reads = [result(oracle['value'] + '\n'), result('-1\n'), result('0\n'), result('NOPERM denied\n')]
        restored.cache.side_effect = [*reads, result('NOPERM admin\n')]
        self.assertEqual(oracle, p.journey('valkey', 'restore', 'RESTORE', oracle, restored))
        self.assertEqual(['GET', 'TTL', 'LLEN', 'GET', 'ACL'], [c.args[0] for c in restored.cache.call_args_list])
        self.assertEqual(('ACL', 'LIST'), restored.cache.call_args.args)
        restored.cache.side_effect = [*reads, result('user default off')]
        with self.assertRaisesRegex(ValueError, 'administration privilege'):
            p.journey('valkey', 'restore', 'RESTORE', oracle, restored)
        for outputs in [[result('wrong\n')], [result(oracle['value'] + '\n'), result('30\n')],
                        [result(oracle['value'] + '\n'), result('-1\n'), result('1\n')],
                        [result(oracle['value'] + '\n'), result('-1\n'), result('0\n'), result('')]]:
            restored.cache.side_effect = outputs
            with self.assertRaises(ValueError):
                p.journey('valkey', 'restore', 'RESTORE', oracle, restored)

    def test_memcached_requires_real_restart_and_preserves_absence_contract_on_restore(self):
        oracle = self.oracle('memcached')
        key = 'acceptance-' + oracle['fixture']
        backend = self.memcached_backend()
        backend.memcache.side_effect = [result('STORED').stdout + '\n',
            f"VALUE {key} 0 64\n{oracle['value']}\nEND\n", 'END\n']
        self.assertEqual(oracle, p.journey('memcached', self.invocation, 'INSTALL', None, backend))
        backend.restart_memcache.assert_called_once_with()
        restored = self.memcached_backend()
        restored.memcache.return_value = 'END\n'
        self.assertEqual(oracle, p.journey('memcached', 'restore', 'RESTORE', oracle, restored))
        restored.restart_memcache.assert_not_called()
        self.assertTrue(restored.memcache.call_args.args[0].startswith('get '))
        restored.spec['processes'][1]['networks'].append('memcache-data')
        with self.assertRaisesRegex(ValueError, 'not isolated'):
            p.journey('memcached', 'restore', 'RESTORE', oracle, restored)
        restored.spec['processes'][1]['networks'].remove('memcache-data')
        restored.memcache.return_value = f'VALUE {key} 0 1\nx\nEND\n'
        with self.assertRaises(ValueError):
            p.journey('memcached', 'restore', 'RESTORE', oracle, restored)

    def test_ntfy_proves_expiration_not_merely_an_advertised_timestamp(self):
        fixture = 'events-' + p.digest(self.invocation.encode())[:24]
        value = p.digest(('synthetic:' + self.invocation).encode())
        posted = {'event': 'message', 'topic': fixture, 'message': value, 'id': 'message01', 'expires': 10000}
        expiring = {'event': 'message', 'topic': fixture + '-expiry', 'message': value, 'id': 'expiry01', 'expires': 1010}
        backend = Mock(context={'expiryGraceSeconds': 5})
        backend.notification.side_effect = [(200, json.dumps(posted)), (200, json.dumps(expiring)),
            (200, json.dumps(expiring)), (200, json.dumps(posted)), (200, ''), (401, ''), (403, '')]
        clock = [1000]
        with patch.object(p.time, 'time', side_effect=lambda: clock[0]), patch.object(p.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)) as sleep:
            oracle = p.journey('ntfy', self.invocation, 'INSTALL', None, backend)
            sleep.assert_called_once_with(15)
        self.assertEqual(1010, oracle['expiryTime'])
        restored = Mock()
        restored.notification.side_effect = [(200, json.dumps(posted)), (200, ''), (403, '')]
        with patch.object(p.time, 'time', return_value=2000), patch.object(p.time, 'sleep') as sleep:
            self.assertEqual(oracle, p.journey('ntfy', 'restore', 'RESTORE', oracle, restored))
            sleep.assert_not_called()
        self.assertTrue(all(len(c.args) == 1 for c in restored.notification.call_args_list))
        restored.notification.side_effect = [(200, json.dumps(posted)), (200, json.dumps(expiring))]
        with patch.object(p.time, 'time', return_value=2000):
            with self.assertRaises(ValueError):
                p.journey('ntfy', 'restore', 'RESTORE', oracle, restored)
        with patch.object(p.time, 'time', return_value=10001):
            with self.assertRaises(ValueError):
                p.journey('ntfy', 'restore', 'RESTORE', oracle, restored)

    def test_source_oracle_unknown_target_and_sql_injection_fail_before_effects(self):
        backend = Mock()
        for args in [('postgres', 'id', 'RESTORE', None), ('postgres', 'id', 'INSTALL', self.oracle('postgres')),
                     ('openbao', 'id', 'INSTALL', None), ('postgres', 'id', 'RESTORE', self.oracle('mariadb')),
                     ('postgres', 'id', 'RESTORE', dict(self.oracle('postgres'), fixture='x;DROP TABLE users'))]:
            with self.assertRaises(ValueError):
                p.journey(*args, backend)
        backend.assert_not_called()
        for value in ('-Uroot', 'a;drop', '../file', 'UPPER', ''):
            with self.assertRaises(ValueError):
                p.identifier(value)
        with self.assertRaises(ValueError):
            p.decode('{"a":1,"a":2}')

    def test_password_only_crosses_stdin_and_tls_client_arguments_are_pinned(self):
        backend = p.ProviderBackend.__new__(p.ProviderBackend)
        backend.target = 'postgres'
        backend.context = {'credentialFile': '/private/unit-secret', 'database': 'allowed', 'username': 'tester'}
        backend.container = 'p0v3-live-q-abcdef123456-canonical-providers-postgres'
        backend.call = Mock(return_value=result('1\n'))
        secret = 'a' * 64
        with patch.object(p, 'private', return_value=secret.encode()):
            backend.sql('SELECT 1;\n')
        argv, stdin, failure = backend.call.call_args.args
        self.assertNotIn(secret, ' '.join(argv))
        self.assertEqual(secret + '\nSELECT 1;\n', stdin)
        self.assertFalse(failure)
        self.assertIn('PGSSLMODE=verify-full', argv[-1])
        self.assertIn('PGSSLROOTCERT=/run/secrets/postgres-ca.pem', argv[-1])
        self.assertIn('psql -X -qAt', argv[-1])
        backend.target = 'mariadb'
        with patch.object(p, 'private', return_value=secret.encode()):
            backend.sql('SELECT 1;\n')
        self.assertIn('--ssl-verify-server-cert', backend.call.call_args.args[0][-1])
        self.assertIn('MYSQL_PWD=', backend.call.call_args.args[0][-1])

    def test_no_subprocess_retry_or_ambient_credentials(self):
        backend = p.ProviderBackend.__new__(p.ProviderBackend)
        backend.prefix = ['/unit/pinned-podman']
        with patch.object(p.subprocess, 'run', return_value=result('ok')) as run:
            backend.call(['inspect', 'unit'])
            self.assertEqual({'PATH': '/usr/bin:/bin', 'HOME': '/root', 'LC_ALL': 'C'}, run.call_args.kwargs['env'])
        with patch.object(p.subprocess, 'run', side_effect=subprocess.TimeoutExpired('unit', 45)) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                backend.call(['restart', 'unit'])
            self.assertEqual(1, run.call_count)
        with patch.object(p.subprocess, 'run', return_value=result(code=1)):
            with self.assertRaises(ValueError):
                backend.call(['exec', 'unit'])

    def test_private_input_and_fresh_artifact_guards(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / 'secret'
            file.write_text('synthetic')
            file.chmod(0o600)
            self.assertEqual(b'synthetic', p.private(file))
            link = root / 'hardlink'
            os.link(file, link)
            with self.assertRaises(ValueError):
                p.private(file)
            link.unlink()
            file.chmod(0o644)
            with self.assertRaises(ValueError):
                p.private(file)
            output = root / 'evidence.json'
            sha = p.save(output, {'unit': True})
            self.assertEqual(sha, hashlib.sha256(output.read_bytes()).hexdigest())
            with self.assertRaises(FileExistsError):
                p.save(output, {'unit': False})

    def test_invocation_binding_exact_assertions_and_independent_scope_readbacks(self):
        with tempfile.TemporaryDirectory() as directory:
            invocation = {'invocationId': self.invocation, 'serviceId': 'memcached', 'surface': 'HEADLESS', 'variant': 'NATIVE',
                          'binding': {'phase': 'INSTALL'}, 'requiredAssertions': sorted(p.ASSERTIONS['memcached'])}
            request = {'schemaVersion': 1, 'invocation': invocation, 'context': {'bundleSha256': 'a' * 64},
                       'sourceOracle': None, 'artifactDirectory': directory}
            backend = self.memcached_backend()
            oracle = self.oracle('memcached')
            key = 'acceptance-' + oracle['fixture']
            backend.memcache.side_effect = ['STORED\n', f"VALUE {key} 0 64\n{oracle['value']}\nEND\n", 'END\n']
            factory = Mock(return_value=backend)
            observed = p.execute(request, 'memcached', factory)
            self.assertEqual(2, backend.observe.call_count)
            self.assertEqual(oracle, observed['oracle'])
            self.assertEqual({name: True for name in p.ASSERTIONS['memcached']}, observed['assertions'])
            self.assertEqual({'provider-readback.json'}, set(observed['artifacts']))
            invocation['requiredAssertions'].append('invented-semantic')
            factory.reset_mock()
            with self.assertRaises(ValueError):
                p.execute(request, 'memcached', factory)
            factory.assert_not_called()

    def test_restore_requires_native_import_marker_no_initializer_replay_and_internal_network(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            backend = p.ProviderBackend.__new__(p.ProviderBackend)
            backend.name = 'q-abcdef123456-canonical-providers'
            backend.invocation = {'binding': {'phase': 'RESTORE'}}
            backend.process = {'id': 'memcached', 'oneShot': False}
            backend.spec = {'processes': [backend.process], 'networks': ['memcache-data']}
            backend.pin = {'runtimeFingerprint': 'a' * 64}
            backend.bundle = {'recoverySourceArchiveSha256': 'b' * 64}
            backend.inspect = Mock()
            member = root / backend.name
            member.mkdir(mode=0o700)
            marker = 'p0v3-native-volume-import-v1\n' + 'a' * 64 + '\n' + 'b' * 64 + '\n'
            for filename in ('runtime.import.complete', 'runtime.import.intent'):
                (member / filename).write_text(marker)
                (member / filename).chmod(0o600)
            network = {'internal': True, 'labels': {'io.p0v3.private-deployment': backend.name,
                       'io.p0v3.runtime-fingerprint': 'a' * 64}}
            def observed(args):
                return result('p0v3-live-' + backend.name + '-memcached\n') if args[0] == 'ps' else result(json.dumps([network]))
            backend.call = Mock(side_effect=observed)
            with patch.object(p, 'ROOT', root):
                backend.observe()
                network['internal'] = False
                with self.assertRaises(ValueError):
                    backend.observe()
                network['internal'] = True
                p.save(member / 'runtime.jobs', {'fingerprint': 'a' * 64, 'started': ['bootstrap'], 'completed': ['bootstrap']})
                with self.assertRaises(ValueError):
                    backend.observe()
                (member / 'runtime.jobs').unlink()
                (member / 'runtime.import.complete').write_text(marker.replace('b' * 64, 'c' * 64))
                with self.assertRaises(ValueError):
                    backend.observe()
            self.assertTrue(all(c.args[0][0] in {'ps', 'network'} for c in backend.call.call_args_list))

    def test_runtime_labels_images_and_network_scope_are_not_caller_booleans(self):
        backend = p.ProviderBackend.__new__(p.ProviderBackend)
        backend.name = 'q-abcdef123456-canonical-providers'
        backend.pin = {'runtimeFingerprint': 'a' * 64}
        process = {'id': 'memcached', 'imageId': 'b' * 64, 'networks': ['memcache-data']}
        observed = {'Config': {'Labels': {'io.p0v3.private-deployment': backend.name, 'io.p0v3.runtime-fingerprint': 'a' * 64}},
                    'Image': 'b' * 64, 'State': {'Status': 'running'}, 'HostConfig': {'PortBindings': {}},
                    'NetworkSettings': {'Networks': {'p0v3-live-' + backend.name + '-memcache-data': {}}}}
        backend.call = Mock(side_effect=lambda args: result(json.dumps([observed])))
        self.assertEqual(observed, backend.inspect(process))
        observed['HostConfig']['PortBindings'] = {'11211/tcp': [{'HostPort': '11211'}]}
        with self.assertRaises(ValueError):
            backend.inspect(process)
        observed['HostConfig']['PortBindings'] = {}
        observed['Config']['Labels']['io.p0v3.runtime-fingerprint'] = 'c' * 64
        with self.assertRaises(ValueError):
            backend.inspect(process)

    def test_entrypoints_pin_helper_source_instead_of_unchecked_import(self):
        sha = hashlib.sha256(PATH.read_bytes()).hexdigest()
        cases = json.loads((PATH.parents[1] / 'cases/manifest.json').read_bytes())['cases']
        targets = {case['serviceId'] for case in cases if case['variant'] == 'NATIVE' and
                   case['serviceId'] in p.ASSERTIONS and 'runners/provider_native.py' in case['runnerFiles']}
        self.assertEqual(targets, {'postgres', 'mariadb', 'memcached', 'valkey'})
        for target in targets:
            source = PATH.with_name(target + '-native.py').read_text()
            self.assertIn(sha, source)
            self.assertIn("namespace['main']('" + target + "')", source)
            self.assertIn('if not __debug__:', source)
            self.assertNotIn('import provider_native', source)


if __name__ == '__main__':
    unittest.main()

"""Provider regression SOURCE ONLY. No product, emulator, network, compilation or build on import.

The later user-authorized test phase may run these injected fixtures. Never point them at a
runtime store: every application, browser and device operation is replaced by an in-memory fake.
"""
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

RUNNERS = Path(__file__).resolve().parents[1] / 'runners'


def load(name):
    source = RUNNERS / name
    spec = importlib.util.spec_from_file_location('source_' + name.replace('-', '_').replace('.', '_'), source)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


native = load('provider_native.py')
sys.modules['provider_native'] = native
class ProviderAdapterSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='provider-source-unit-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.root.chmod(0o700)

    def test_native_sql_restore_reads_original_rows_without_creating_new_rows(self):
        source = 'native-original'
        oracle = {'provider': 'postgres', 'fixture': 'q_' + native.digest(source.encode())[:24],
                  'value': native.digest(('synthetic:' + source).encode())}
        calls = []
        class SQL:
            context = {'database': 'qualification', 'deniedDatabase': 'postgres'}
            def sql(self, statement, database=None, allow_failure=False):
                calls.append(statement)
                if statement.startswith('SELECT value'):
                    return subprocess.CompletedProcess([], 0, oracle['value'] + '\n1\n', '')
                if database == 'postgres' or statement.startswith('CREATE ROLE'):
                    return subprocess.CompletedProcess([], 1, '', 'ERROR: 42501')
                raise AssertionError('unexpected write in cold readback')
        self.assertEqual(oracle, native.journey('postgres', 'different-restore-id', 'RESTORE', oracle, SQL()))
        self.assertEqual(3, len(calls))
        self.assertFalse(any('CREATE TABLE' in call or 'INSERT' in call for call in calls))
        with self.assertRaises(ValueError):
            native.journey('postgres', 'different-restore-id', 'RESTORE', dict(oracle, fixture='q_forged'), SQL())

    def test_mariadb_valkey_and_memcached_original_data_and_authorization_fail_closed(self):
        original = 'maria-source'
        source = {'provider': 'mariadb', 'fixture': 'q_' + native.digest(original.encode())[:24],
                  'value': native.digest(('synthetic:' + original).encode())}
        class Maria:
            context = {'database': 'qualification', 'deniedDatabase': 'mysql'}
            def sql(self, statement, database=None, allow_failure=False):
                if statement.startswith('SELECT value'):
                    return subprocess.CompletedProcess([], 0, source['value'] + '\n1\n', '')
                if database == 'mysql':
                    return subprocess.CompletedProcess([], 1, '', 'ERROR 1044 (42000): access denied')
                if statement.startswith('CREATE USER'):
                    return subprocess.CompletedProcess([], 1, '', 'ERROR 1227 (42000): privilege denied')
                raise AssertionError('restored MariaDB attempted to write')
        self.assertEqual(source, native.journey('mariadb', 'maria-target', 'RESTORE', source, Maria()))
        valkey = {'provider': 'valkey', 'fixture': 'q_' + '1' * 24, 'value': 'a' * 64}
        class Cache:
            def cache(self, *arguments, **kwargs):
                command = arguments[0]
                if command == 'GET':
                    return subprocess.CompletedProcess([], 0, 'NOPERM' if arguments[1].startswith('foreign:') else valkey['value'], '')
                if command == 'TTL':
                    return subprocess.CompletedProcess([], 0, '-1', '')
                if command == 'LLEN':
                    return subprocess.CompletedProcess([], 0, '0', '')
                if command == 'ACL':
                    return subprocess.CompletedProcess([], 1, '', 'NOPERM')
                raise AssertionError('restored Valkey attempted to mutate queue')
        self.assertEqual(valkey, native.journey('valkey', 'valkey-target', 'RESTORE', valkey, Cache()))
        class UnsafeCache:
            process = {'networks': ['memcache-data']}
            spec = {'processes': [{'id': 'memcached', 'networks': ['memcache-data']},
                                  {'id': 'foreign', 'networks': ['memcache-data']}]}
            def memcache(self, data):
                return 'END\n'
        memcached = {'provider': 'memcached', 'fixture': 'q_' + '2' * 24, 'value': 'b' * 64}
        with self.assertRaisesRegex(ValueError, 'isolated'):
            native.journey('memcached', 'memcache-target', 'RESTORE', memcached, UnsafeCache())

    def test_no_native_retry_on_lost_ack_and_phase_authority(self):
        class Uncertain:
            def sql(self, statement, *args, **kwargs):
                self.calls.append(statement)
                raise TimeoutError('committed but acknowledgement lost')
            def __init__(self):
                self.calls = []
        backend = Uncertain()
        with self.assertRaises(TimeoutError):
            native.journey('mariadb', 'original-native', 'INSTALL', None, backend)
        self.assertEqual(1, len(backend.calls))
        for target in native.ASSERTIONS:
            with self.assertRaises(ValueError):
                native.journey(target, 'other', 'RESTORE', None, None)
            with self.assertRaises(ValueError):
                native.journey(target, 'other', 'INSTALL', {'provider': target}, None)

    def test_private_input_permissions_and_assertion_based_optimized_refusal(self):
        file = self.root / 'private-input'
        file.write_bytes(b'original evidence')
        file.chmod(0o600)
        self.assertEqual(b'original evidence', native.private(file))
        file.chmod(0o644)
        with self.assertRaises(ValueError):
            native.private(file)
        file.chmod(0o600)
        alias = self.root / 'alias'
        alias.symlink_to(file)
        with self.assertRaises(ValueError):
            native.private(alias)
        source = RUNNERS / 'provider_native.py'
        for optimize in (1, 2):
            compiled = compile(source.read_bytes(), str(source), 'exec', optimize=optimize)
            forbidden_import = Mock(side_effect=AssertionError('optimized import attempted'))
            with self.assertRaises(SystemExit) as refusal:
                exec(compiled, {'__name__': '__main__', '__file__': str(source),
                                '__builtins__': {'SystemExit': SystemExit, '__import__': forbidden_import}})
            self.assertEqual(refusal.exception.code, 'Optimized Python refused before imports or effects')
            forbidden_import.assert_not_called()


if __name__ == '__main__':
    unittest.main()

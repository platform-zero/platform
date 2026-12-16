"""Debian guest guard. The separate retained-controller test covers its own locked bytes."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import MagicMock, patch

SCRIPT = Path(__file__).resolve().parents[1] / 'graph/resources/fragments/v3/homeassistant/r1/recovery-postgres.py'
spec = importlib.util.spec_from_file_location('guest_recorder_guard', SCRIPT)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
URL = ('postgresql+psycopg2://recorder:' + 'c' * 64 + '@postgres:5432/recorder'
       '?sslmode=verify-full&sslrootcert=/run/secrets/postgres-ca.pem')
CONFIG = 'homeassistant:\nrecorder:\n  db_url: !env_var P0_RECORDER_URL\n'
OIDC = CONFIG + f"auth_oidc:\n  discovery_url: '{guard.ISSUER}/.well-known/openid-configuration'\n"
SUBJECT = 'f58ceec1-4986-4ff6-81e0-810798ff0c9c'
BINDING = hashlib.sha256(f'{guard.ISSUER}.{SUBJECT}'.encode('ascii')).hexdigest()


class Recorder(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.auth = self.root / '.storage'
        self.auth.mkdir(mode=0o700)
        self.config = self.root / 'configuration.yaml'
        self.config.write_text(OIDC)
        self.config.chmod(0o600)
        self.save('onboarding', 4, {'done': ['user', 'core_config', 'integration', 'analytics']})
        self.owner('auth_oidc', 'default', {'sub': BINDING})
        driver = MagicMock()
        self.enterContext(patch.dict(sys.modules, {'psycopg2': driver,
            'homeassistant.components.recorder.db_schema': MagicMock(SCHEMA_VERSION=71)}))
        self.enterContext(patch.dict(guard.os.environ, P0_RECORDER_URL=URL, P0_HOME_OWNER=SUBJECT))
        self.connect = driver.connect
        self.cur = driver.connect.return_value.cursor.return_value.__enter__.return_value
        self.cur.__iter__.return_value = [(x,) for x in guard.TABLES]
        self.cur.fetchone.return_value = (71,)

    def save(self, key, version, data):
        file = self.auth / key
        file.write_text(json.dumps(dict(key=key, version=version, data=data)))
        file.chmod(0o600)

    def owner(self, provider, identity, data):
        self.save('auth', 1, dict(users=[dict(id='original', is_owner=True, is_active=True, system_generated=False)],
            credentials=[dict(user_id='original', auth_provider_type=provider, auth_provider_id=identity, data=data)]))

    def test_read_only_tls_no_new_files(self):
        before = {p: p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        guard.verify(self.root)
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob('*') if p.is_file()})
        kw = self.connect.call_args.kwargs
        self.assertEqual((kw['host'], kw['dbname'], kw['user']), ('postgres', 'recorder', 'recorder'))
        self.assertEqual((kw['sslmode'], kw['sslrootcert']), ('verify-full', '/run/secrets/postgres-ca.pem'))
        self.assertIn('default_transaction_read_only=on', kw['options'])
        self.assertEqual(len(self.cur.execute.call_args_list), 2)
        for call in self.cur.execute.call_args_list:
            self.assertTrue(call.args[0].startswith('SELECT '))
        self.connect.return_value.close.assert_called_once()

    def test_only_native_install_may_start_without_original_auth_and_schema(self):
        guard.os.environ['P0_HOME_OWNER']='native'
        self.config.write_text(CONFIG)
        (self.auth/'auth').unlink()
        guard.verify(self.root, 'install')
        for phase in ('return', 'fresh', None):
            with self.assertRaises((FileNotFoundError, ValueError)):
                guard.verify(self.root, phase)
        with patch.dict(guard.os.environ, P0_RECORDER_URL=URL.replace('verify-full', 'disable')):
            with self.assertRaises(ValueError):
                guard.verify(self.root, 'install')
        self.config.write_text(CONFIG + '  db_url: other\n')
        with self.assertRaises(ValueError):
            guard.verify(self.root, 'install')
        self.connect.assert_not_called()

    def test_commissioned_owner_can_finish_pending_wizard_but_not_be_replaced(self):
        self.save('onboarding', 4, {'done': ['user']})
        guard.verify(self.root, 'return')
        self.save('onboarding', 4, {'done': []})
        with self.assertRaises(ValueError):
            guard.verify(self.root, 'return')
        self.connect.assert_called_once()

    def test_oidc_install_requires_the_exact_owner_even_before_core_starts(self):
        (self.auth/'onboarding').unlink()
        guard.verify(self.root,'install')
        self.owner('auth_oidc','default',{'sub': 'a'*64})
        with self.assertRaises(ValueError):
            guard.verify(self.root,'install')
        self.config.write_text(CONFIG)
        with self.assertRaises(ValueError):
            guard.verify(self.root,'install')
        self.connect.assert_not_called()

    def test_direct_needs_linked_original_provider(self):
        guard.os.environ['P0_HOME_OWNER']='native'
        self.config.write_text(CONFIG)
        self.owner('homeassistant', None, {'username': 'original'})
        with self.assertRaises(FileNotFoundError):
            guard.verify(self.root)
        self.save('auth_provider.homeassistant', 1, {'users': [{'username': 'original', 'password': 'test-hash'}]})
        guard.verify(self.root)

    def test_refuse_foreign_subject_config_and_url_before_connect(self):
        for key, value in [('verify-full', 'require'), ('@postgres:', '@foreign:'), ('/recorder?', '/other?')]:
            with self.subTest(key=key), patch.dict(guard.os.environ, P0_RECORDER_URL=URL.replace(key, value)):
                with self.assertRaises(ValueError):
                    guard.verify(self.root)
        self.owner('auth_oidc', 'default', {'sub': 'a' * 64})
        with self.assertRaises(ValueError):
            guard.verify(self.root)
        self.owner('auth_oidc', 'other', {'sub': BINDING})
        with self.assertRaises(ValueError):
            guard.verify(self.root)
        self.config.write_text('homeassistant:\nrecorder:\n')
        with self.assertRaisesRegex(ValueError, 'configuration'):
            guard.verify(self.root)
        self.connect.assert_not_called()

    def test_missing_or_different_schema_never_migrated(self):
        for version in [70, 72, None]:
            self.cur.fetchone.return_value = (version,)
            with self.assertRaisesRegex(ValueError, 'schema'):
                guard.verify(self.root)
        self.cur.__iter__.return_value = [('states',)]
        with self.assertRaisesRegex(ValueError, 'tables'):
            guard.verify(self.root)
        self.connect.return_value.commit.assert_not_called()


if __name__ == '__main__':
    unittest.main()

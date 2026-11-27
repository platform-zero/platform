"""Source-only Planka adapter regression definitions. Not executed in implementation run."""
from pathlib import Path
import runpy
import tempfile
import os
import unittest


RUNNERS = Path(__file__).resolve().parent.parent / 'runners'
NATIVE = runpy.run_path(str(RUNNERS / 'planka-native.py'))
BROWSER = runpy.run_path(str(RUNNERS / 'planka-browser.py'))


class FakePlanka:
    def __init__(self, name='p0v3-browser-0123456789abcdef'):
        self.name = name
        self.denials = []
        self.comment = 'Retained comment ' + name

    def api(self, path, **kwargs):
        if path == '/projects':
            return {'items': [{'id': '101', 'name': self.name}]}
        if path == '/projects/101/boards':
            return {'items': [{'id': '102', 'name': self.name}]}
        if path == '/boards/102/lists':
            return {'items': [{'id': '103', 'name': 'Done'}]}
        if path == '/lists/103/cards':
            return {'items': [{'id': '104', 'name': self.name}]}
        if path == '/projects/101':
            return {'item': {'id': '101', 'name': self.name}}
        if path == '/boards/102':
            return {'item': {'id': '102', 'name': self.name, 'projectId': '101'}}
        if path == '/cards/104':
            return {'item': {'id': '104', 'name': self.name, 'boardId': '102', 'listId': '103',
                             'description': 'Synthetic invocation-bound browser restore fixture'}}
        if path == '/cards/104/comments':
            return {'items': [{'id': '105', 'text': self.comment}]}
        raise AssertionError('Unexpected API read: ' + path)

    def request(self, path, role, **kwargs):
        self.denials.append((path, role))
        return 403, {'error': 'denied'}


class FakeChromium:
    def __init__(self):
        self.args = None
        self.profile = None

    def launch_persistent_context(self, user_data_dir, **options):
        self.profile = user_data_dir
        self.args = options
        return object()


class FakeDriver:
    def __init__(self):
        self.chromium = FakeChromium()


class PlankaAdapterSourceTest(unittest.TestCase):
    def test_browser_oracle_uses_original_ids_and_native_outsider_denial(self) -> None:
        client = FakePlanka()
        oracle = BROWSER['lookup'](client, client.name)
        self.assertEqual(oracle['cardId'], '104')
        self.assertEqual(oracle['commentId'], '105')
        observed = NATIVE['readback'](client, oracle)
        self.assertTrue(all(observed.values()))
        self.assertEqual(len(client.denials), 3)
        self.assertTrue(all(role == 'outsider' for _, role in client.denials))
        client.comment = 'silently recreated different comment'
        self.assertFalse(NATIVE['readback'](client, oracle)['comment-readback'])
        with self.assertRaises((ValueError, AssertionError)):
            NATIVE['readback'](client, dict(oracle, cardId='999'))

    def test_duplicate_original_browser_object_refuses_replay(self) -> None:
        client = FakePlanka()
        original = client.api

        def ambiguous(path, **kwargs):
            result = original(path, **kwargs)
            if path == '/projects':
                result['items'].append({'id': '999', 'name': client.name})
            return result

        client.api = ambiguous
        with self.assertRaisesRegex(ValueError, 'not uniquely present'):
            BROWSER['lookup'](client, client.name)

    def test_private_original_hostname_browser_bridge_never_disables_tls(self) -> None:
        with tempfile.TemporaryDirectory(prefix='planka-bridge-test-') as tmp:
            profile = Path(tmp) / 'profile'
            profile.mkdir(mode=0o700)
            executable = Path(tmp) / 'browser'
            executable.write_bytes(b'not executable: browser launch is fake')
            context = {'bridge': {'originalHost': 'planka.datamancy.net', 'port': 443,
                                  'caFile': '/original/ca.pem', 'address': '10.23.4.5',
                                  'sourceStoppedProofSha256': 'a' * 64,
                                  'targetIsolationProofSha256': 'b' * 64},
                       'caFile': '/original/ca.pem', 'isolatedBrowserProfile': str(profile),
                       'browserCaAdoptionProofSha256': 'c' * 64}
            driver = FakeDriver()
            BROWSER['browser_context'](driver, executable, 'RESTORE', context,
                                       'https://planka.datamancy.net/')
            self.assertEqual(driver.chromium.profile, str(profile))
            self.assertFalse(driver.chromium.args['ignore_https_errors'])
            self.assertIn('--host-resolver-rules=MAP planka.datamancy.net 10.23.4.5, EXCLUDE localhost',
                          driver.chromium.args['args'])
            for changed in ({'originalHost': 'foreign.datamancy.net'},
                            {'address': '127.0.0.1'}, {'sourceStoppedProofSha256': 'bad'}):
                invalid = dict(context, bridge=dict(context['bridge'], **changed))
                with self.assertRaises((ValueError, KeyError)):
                    BROWSER['browser_context'](driver, executable, 'RESTORE', invalid,
                                               'https://planka.datamancy.net/')
            with self.assertRaises((ValueError, KeyError)):
                BROWSER['browser_context'](driver, executable, 'INSTALL', context,
                                           'https://planka.datamancy.net/')

    def test_failed_browser_ui_action_never_falls_back_to_native_api_write(self) -> None:
        calls = []

        class RefuseClick:
            def click(self):
                calls.append('ui-create-project')
                raise InterruptedError('UI action acknowledgment lost')

        class Page:
            def get_by_role(self, *args, **kwargs):
                return RefuseClick()

        with self.assertRaises(InterruptedError):
            BROWSER['create_in_ui'](Page(), 'original-name', 'original-description')
        self.assertEqual(calls, ['ui-create-project'])

    def test_private_adapter_input_refuses_symlink_even_if_target_is_mode600(self) -> None:
        with tempfile.TemporaryDirectory(prefix='planka-private-test-') as tmp:
            secret = Path(tmp) / 'original.json'
            secret.write_text('{"owner":"synthetic"}')
            secret.chmod(0o600)
            linked = Path(tmp) / 'substitute.json'
            linked.symlink_to(secret)
            with self.assertRaises((ValueError, OSError)):
                BROWSER['private'](linked)
            with self.assertRaises((ValueError, OSError)):
                NATIVE['private'](linked)
            self.assertEqual(os.stat(secret).st_mode & 0o777, 0o600)

    def test_effectful_python_guards_optimized_mode_before_imports(self) -> None:
        for file in ('planka-native.py', 'planka-browser.py'):
            text = (RUNNERS / file).read_text()
            self.assertLess(text.index('if not __debug__:'), text.index('import argparse'))
            self.assertIn('Optimized Python refused', text)


if __name__ == '__main__':
    unittest.main()

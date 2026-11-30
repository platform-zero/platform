"""Offline Planka adapter controls. No browser launch, product, or real case inputs."""
import hashlib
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
        self.members = [{'boardId': '102', 'userId': '201'}]
        self.actors = {'owner': {'id': '201'}, 'outsider': {'id': '202'}}
        self.project_type = 'private'
        self.comment = 'Retained comment ' + name

    def api(self, path, **kwargs):
        if path == '/projects/101':
            return {'item': {'id': '101', 'name': self.name, 'type': self.project_type}}
        if path == '/boards/102':
            return {'item': {'id': '102', 'name': self.name, 'projectId': '101'},
                    'included': {'boardMemberships': self.members,
                                 'lists': [{'id': '103', 'name': 'Done', 'boardId': '102'}]}}
        if path == '/cards/104':
            return {'item': {'id': '104', 'name': self.name, 'boardId': '102', 'listId': '103',
                             'description': 'Synthetic invocation-bound browser restore fixture'}}
        if path == '/cards/104/comments':
            return {'items': [{'id': '105', 'cardId': '104', 'userId': '201', 'text': self.comment}]}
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
        oracle = BROWSER['lookup'](client, client.name, '104', client.actors)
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
            if path == '/cards/104/comments':
                result['items'].append(dict(result['items'][0], id='999'))
            return result

        client.api = ambiguous
        with self.assertRaisesRegex(ValueError, 'not uniquely present'):
            BROWSER['lookup'](client, client.name, '104', client.actors)

    def test_original_actor_ids_and_roles_not_just_two_successful_logins(self):
        credentials = {k: {'username': k} for k in ('owner', 'outsider')}
        users = {k: {'id': i, 'role': r, 'name': k, 'username': k} for k, i, r in
                 [('owner', '201', 'admin'), ('outsider', '202', 'boardUser')]}

        class Client:
            def api(self, path, role):
                assert path == '/users/me'
                return {'item': users[role]}

        with tempfile.TemporaryDirectory() as tmp:
            proof = Path(tmp) / 'synthetic.json'
            raw = b'{"ownerId":"201","outsiderId":"202"}'
            proof.write_bytes(raw)
            proof.chmod(0o600)
            context = {'originalPlankaEnrollmentFile': str(proof),
                       'originalPlankaEnrollmentSha256': hashlib.sha256(raw).hexdigest()}
            self.assertEqual(BROWSER['original_actors'](Client(), credentials, context), users)
            for changed in ({'id': '203'}, {'role': 'admin'}):
                original = users['outsider']
                users['outsider'] = dict(original, **changed)
                with self.assertRaisesRegex(ValueError, 'principal'):
                    BROWSER['original_actors'](Client(), credentials, context)
                users['outsider'] = original

    def test_noop_done_to_done_rejected_before_move_control(self):
        client = FakePlanka()
        with self.assertRaisesRegex(ValueError, 'not in Todo'):
            BROWSER['move_to_done'](None, client, '104', client.name)

    def test_native_denial_does_not_imply_private_board_nonmembership(self):
        client = FakePlanka()
        client.members.append({'userId': '202', 'boardId': '102'})
        with self.assertRaisesRegex(ValueError, 'nonmember'):
            BROWSER['lookup'](client, client.name, '104', client.actors)
        client.members.pop()
        client.project_type = 'shared'
        with self.assertRaisesRegex(ValueError, 'private project'):
            BROWSER['lookup'](client, client.name, '104', client.actors)

    def test_browser_denial_requires_the_right_session_on_both_original_routes(self):
        origin = 'https://planka.datamancy.net/'
        client = FakePlanka()
        oracle = BROWSER['lookup'](client, client.name, '104', client.actors)
        board, card = origin + 'boards/102', origin + 'cards/104'

        class Locator:
            def __init__(self, present, text=''):
                self.present, self.text = present, text

            def wait_for(self, **kwargs):
                if not self.present:
                    raise TimeoutError('no visible match')

            def is_visible(self):
                return self.present

            def inner_text(self):
                return self.text

        class Page:
            def __init__(self, views):
                self.views, self.visited = views, []

            def goto(self, url, **kwargs):
                self.visited.append(url)
                self.url, self.lines = self.views[url]

            def locator(self, selector):
                if selector == 'body':
                    return Locator(True, '\n'.join(self.lines))
                assert selector == "input[type='password']"
                return Locator('password input' in self.lines)

            def get_by_text(self, text, **kwargs):
                return Locator(any(text == line if isinstance(text, str) else text.fullmatch(line)
                                   for line in self.lines))

        outsider = {url: (url, ['Nonmember', label + ' not found'])
                    for url, label in ((board, 'Board'), (card, 'Card'))}
        anonymous = {url: (origin + 'login', ['password input']) for url in (board, card)}
        for views, actor in ((outsider, 'Nonmember'), (anonymous, None)):
            page = Page(views)
            BROWSER['deny_in_ui'](page, origin, oracle, actor)
            self.assertEqual(page.visited, [board, card])
        for wrong_card in (anonymous[card], (card, []), (card, ['Card not found']),
                           (card, ['Nonmember', 'Card not found', oracle['comment']])):
            with self.subTest(wrong_card=wrong_card), self.assertRaises((ValueError, TimeoutError)):
                BROWSER['deny_in_ui'](Page({**outsider, card: wrong_card}), origin, oracle, 'Nonmember')
        with self.assertRaises(TimeoutError):
            BROWSER['deny_in_ui'](Page({board: (origin + 'login', [])}), origin, oracle)

    def test_planka_appliance_selector_still_refuses_before_touching_inputs(self):
        gate = runpy.run_path(str(RUNNERS.parent / 'scripts/qualified-runner.py'))['appliance_browser']
        with self.assertRaisesRegex(ValueError, 'Unsupported case'):
            gate(['--check-appliance-browser', 'planka--workflow--web--browser',
                  *(['not-an-input'] * 9), '--no-effects'])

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

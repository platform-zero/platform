"""Synthetic unit clients only: does not invoke the native adapter, network or runtime."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('planka_qualified', Path(__file__).parents[1] / 'runners/planka-native.py')
planka = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(planka)


class Client:
    def __init__(self, *args):
        self.calls = []
        self.denied = True
        self.changed = False
        self.project = {'id': '1', 'name': ''}
        self.board = {'id': '2', 'projectId': '1', 'name': ''}
        self.card = {'id': '5', 'boardId': '2', 'listId': '3', 'name': '', 'description': ''}
        self.comment = {'id': '6', 'text': ''}

    def login(self, credentials):
        self.calls.append(('login',))

    def api(self, path, role='owner', body=None, method='GET'):
        self.calls.append((method, path))
        if method == 'POST':
            if path == '/projects':
                self.project.update(body)
                return {'item': self.project.copy()}
            if path.endswith('/boards'):
                self.board.update(body)
                return {'item': self.board.copy()}
            if path.endswith('/lists'):
                return {'item': {'id': '3' if body['type'] == 'active' else '4'}}
            if path.endswith('/cards'):
                self.card.update(body)
                return {'item': self.card.copy()}
            if path.endswith('/comments'):
                self.comment.update(body)
                return {'item': self.comment.copy()}
        if method == 'PATCH':
            self.card.update(body)
            return {'item': self.card.copy()}
        if path == '/projects/1':
            return {'item': self.project.copy()}
        if path == '/boards/2':
            return {'item': self.board.copy()}
        if path == '/cards/5':
            return {'item': {**self.card, **({'name': 'tampered'} if self.changed else {})}}
        if path == '/cards/5/comments':
            return {'items': [self.comment.copy()]}
        raise AssertionError(path)

    def request(self, path, role):
        self.calls.append(('denial', path))
        return (404 if self.denied else 200), {}


class PlankaAdapterTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.credentials = Path(self.temp.name) / 'credentials.json'
        self.credentials.write_text(json.dumps({'owner': {'username': 'fixture-owner', 'password': 'synthetic'},
                                               'outsider': {'username': 'fixture-outsider', 'password': 'synthetic-other'}}))
        self.credentials.chmod(0o600)
        self.client = Client()
        self.request = {'schemaVersion': 1, 'invocation': {'invocationId': 'fixture-invocation', 'serviceId': 'planka',
            'surface': 'HEADLESS', 'variant': 'NATIVE', 'journey': 'workflow',
            'binding': {'generationId': 'q-111111111111', 'phase': 'INSTALL'},
            'requiredAssertions': ['board-card-history', 'moved-list', 'comment-readback', 'authorization-denial']},
            'context': {'credentials': str(self.credentials), 'caFile': '/fixture/ca.pem', 'origin': 'https://planka.datamancy.net'},
            'url': None, 'sourceOracle': None}

    def tearDown(self):
        self.temp.cleanup()

    def execute(self, runtime=lambda *args: {'restore-isolation': True, 'bootstrap-not-replayed': True}):
        return planka.execute(self.request, lambda *args: self.client, runtime)

    def test_install_uses_real_semantic_response_and_original_ids(self):
        assertions, oracle = self.execute()
        self.assertTrue(all(assertions.values()))
        self.assertEqual('5', oracle['cardId'])
        self.assertIn(('PATCH', '/cards/5'), self.client.calls)
        self.assertIn(('denial', '/cards/5'), self.client.calls)

    def test_restore_only_reads_original_records(self):
        _, oracle = self.execute()
        self.client.calls.clear()
        self.request['sourceOracle'] = oracle
        self.request['invocation']['binding'] = {'generationId': 'q-222222222222', 'phase': 'RESTORE'}
        self.request['invocation']['requiredAssertions'] += ['source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed']
        assertions, observed = self.execute()
        self.assertEqual(oracle, observed)
        self.assertTrue(all(assertions.values()))
        self.assertFalse(any(c[0] in ('POST', 'PATCH') for c in self.client.calls))

    def test_historical_tampering_cannot_pass_source_readback(self):
        _, oracle = self.execute()
        self.request['sourceOracle'] = oracle
        self.request['invocation']['binding']['phase'] = 'RESTORE'
        self.request['invocation']['requiredAssertions'] += ['source-oracle-readback']
        self.client.changed = True
        assertions, _ = self.execute()
        self.assertFalse(assertions['board-card-history'])
        self.assertFalse(assertions['source-oracle-readback'])

    def test_successful_outsider_read_is_a_failure(self):
        self.client.denied = False
        assertions, _ = self.execute()
        self.assertFalse(assertions['authorization-denial'])

    def test_runtime_isolation_failure_propagates_without_success_result(self):
        _, self.request['sourceOracle'] = self.execute()
        self.request['invocation']['binding']['phase'] = 'RESTORE'
        def failed(*args):
            raise ValueError('unverified isolation')
        with self.assertRaises(ValueError):
            self.execute(failed)

    def test_unsupported_assertion_is_not_green(self):
        self.request['invocation']['requiredAssertions'].append('browser-workflow')
        with self.assertRaises(ValueError):
            self.execute()

    def test_foreign_invocations_refused_before_client_effects(self):
        for key, value in [('serviceId', 'forgejo'), ('surface', 'WEB'), ('variant', 'BROWSER'), ('journey', 'other')]:
            request = copy.deepcopy(self.request)
            request['invocation'][key] = value
            with self.assertRaises(ValueError):
                planka.execute(request, lambda *args: self.client)
        self.assertEqual([], self.client.calls)

    def test_historical_ids_cannot_inject_paths(self):
        oracle = planka.fixture(self.client, 'fixture')
        oracle['cardId'] = '../projects'
        with self.assertRaises(ValueError):
            planka.readback(self.client, oracle)

    def test_private_inputs_and_fresh_results(self):
        link = Path(self.temp.name) / 'linked'
        link.symlink_to(self.credentials)
        with self.assertRaises(ValueError):
            planka.private(link)
        self.credentials.chmod(0o644)
        with self.assertRaises(ValueError):
            planka.private(self.credentials)
        result = Path(self.temp.name) / 'result.json'
        self.assertEqual(64, len(planka.save(result, {'fixture': True})))
        self.assertEqual(0o600, result.stat().st_mode & 0o777)
        with self.assertRaises(FileExistsError):
            planka.save(result, {'fixture': False})
        with self.assertRaises(ValueError):
            planka.unique([('key', 1), ('key', 2)])

    def test_redirect_and_foreign_origin_refused(self):
        self.assertIsNone(planka.NoRedirect().redirect_request(None, None, None, None, None, None))
        for origin in ['http://planka.datamancy.net', 'https://datamancy.net', 'https://planka.datamancy.net.evil',
                       'https://planka.datamancy.net/?token=secret', 'https://user@planka.datamancy.net']:
            with self.assertRaises(ValueError):
                planka.Client(origin, '/not-read')


if __name__ == '__main__':
    unittest.main()

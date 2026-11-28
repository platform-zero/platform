"""Unit-only files/notebook adapters: no network, native client or kernel execution."""
import copy
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch


def module(name):
    path = Path(__file__).parents[1] / 'runners' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


F = module('seafile-native')
N = module('jupyter-notebook-native')
REPO = '12345678-1234-1234-1234-123456789abc'
CREDENTIALS = {role: {'username': role + '@localhost.invalid', 'password': role + '-password'}
               for role in ('owner', 'reader', 'outsider')}


class FilesDouble:
    def __init__(self, *args):
        self.calls = []; self.payload = b''; self.shared = False
    def login(self, credentials):
        self.calls.append(('login',)); self.credentials = credentials
    def api(self, path, role=None, method='GET', form=None):
        self.calls.append((method, path)); return {'repo_id': REPO}
    def upload(self, repo, filename, payload):
        self.calls.append(('upload',)); self.payload = payload
    def denied(self, repo, filename, role):
        return role == 'outsider' or not self.shared
    def share(self, repo, username, grant):
        self.calls.append(('share', grant)); self.shared = grant
    def download(self, repo, filename, role='owner'):
        return self.payload


class NotebookDouble:
    def __init__(self, *args):
        self.calls = []; self.stored = None
    def execute(self, marker):
        self.calls.append(('execute', marker)); return marker + '\n'
    def api(self, path, method='GET', value=None):
        self.calls.append((method, path))
        if method == 'PUT': self.stored = copy.deepcopy(value['content'])
        return {'content': self.stored}
    def request(self, *args, **kwargs):
        return 403, b'forbidden'


class AdapterTests(unittest.TestCase):
    def request(self, root, service, assertions):
        credential = root / 'credentials.json'
        F.save(credential, CREDENTIALS)
        context = {'endpoint': 'https://files:8443', 'caFile': str(root / 'ca.pem'), 'credentialsFile': str(credential)}
        if service == 'jupyter-notebook':
            context = {'endpoint': 'https://notebook:8443', 'caFile': str(root / 'ca.pem'), 'tokenFile': str(root / 'token')}
        return {'schemaVersion': 1, 'invocation': {'invocationId': 'case-unit', 'serviceId': service,
                'surface': 'HEADLESS', 'journey': 'workflow', 'variant': 'NATIVE', 'requiredAssertions': assertions,
                'binding': {'phase': 'INSTALL'}}, 'artifactDirectory': str(root), 'context': context,
                'url': None, 'sourceOracle': None}

    def test_files_native_operations_and_restore_no_upload_or_reshare(self):
        client = FilesDouble()
        assertions, oracle = F.exercise(client, CREDENTIALS, 'INSTALL', None)
        self.assertTrue(all(assertions.values()))
        self.assertEqual(client.calls.count(('upload',)), 1)
        self.assertEqual([call for call in client.calls if call[0] == 'share'], [('share', True), ('share', False)])
        client.calls.clear()
        restored, unchanged = F.exercise(client, CREDENTIALS, 'RESTORE', oracle)
        self.assertEqual(unchanged, oracle); self.assertTrue(restored['source-oracle-readback'])
        self.assertEqual(client.calls, [('login',)])
        client.payload = b'tampered'
        self.assertFalse(F.exercise(client, CREDENTIALS, 'RESTORE', oracle)[0]['file-bytes'])
        with self.assertRaises(ValueError): F.exercise(client, CREDENTIALS, 'RESTORE', {**oracle, 'filename': '../escape'})
        with self.assertRaises(ValueError): F.exercise(client, CREDENTIALS, 'unknown', None)
        with self.assertRaises(ValueError): F.exercise(client, CREDENTIALS, 'INSTALL', oracle)
        client.denied = lambda *args: False
        with self.assertRaises(ValueError): F.exercise(client, CREDENTIALS, 'INSTALL', None)

    def test_files_result_bound_and_unknown_semantics_never_green(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            request = self.request(root, 'seafile', ['file-bytes', 'sharing-revocation', 'authorization-denial', 'sync-conflict'])
            self.assertFalse(F.run(request, root / 'adapter-result.json', FilesDouble))
            result = F.read_json(root / 'adapter-result.json')
            self.assertFalse(result['assertions']['sync-conflict'])
            self.assertEqual(result['invocationId'], 'case-unit')
            self.assertEqual(result['artifacts']['files-observation.json'], hashlib.sha256((root / 'files-observation.json').read_bytes()).hexdigest())
            with self.assertRaises(ValueError): F.run(request, root / 'adapter-result.json', FilesDouble)
            with self.assertRaises(FileExistsError): F.run(request, root / 'other-result.json', FilesDouble)

    def test_files_uncertain_upload_retains_intent_without_retry_or_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); request = self.request(root, 'seafile', ['file-bytes'])
            client = FilesDouble(); client.upload = Mock(side_effect=TimeoutError('ambiguous'))
            with self.assertRaises(TimeoutError): F.run(request, root / 'adapter-result.json', lambda *args: client)
            client.upload.assert_called_once()
            self.assertTrue((root / 'files-intent.json').exists())
            self.assertFalse((root / 'adapter-result.json').exists())

    def test_notebook_saved_output_is_original_and_restore_does_not_rewrite(self):
        client = NotebookDouble()
        assertions, oracle = N.exercise(client, 'INSTALL', None)
        self.assertTrue(all(assertions.values()))
        client.calls.clear()
        assertions, same = N.exercise(client, 'RESTORE', oracle)
        self.assertEqual(same, oracle); self.assertTrue(assertions['source-oracle-readback'])
        self.assertFalse(any(call[0] == 'PUT' for call in client.calls))
        self.assertNotEqual([call[1] for call in client.calls if call[0] == 'execute'][0], oracle['marker'])
        client.stored['cells'][0]['outputs'][0]['text'] = 'tampered'
        self.assertFalse(N.exercise(client, 'RESTORE', oracle)[0]['saved-notebook'])
        with self.assertRaises(ValueError): N.exercise(client, 'RESTORE', {**oracle, 'filename': '../other'})

    def test_notebook_runner_binding_and_missing_recovery_attestation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); request = self.request(root, 'jupyter-notebook', ['kernel-execution', 'saved-notebook', 'authorization-denial', 'restore-isolation'])
            self.assertFalse(N.run(request, root / 'adapter-result.json', NotebookDouble))
            result = N.load(root / 'adapter-result.json')
            self.assertFalse(result['assertions']['restore-isolation'])
            self.assertTrue(result['assertions']['kernel-execution'])
            self.assertEqual(result['artifacts']['notebook-observation.json'], hashlib.sha256((root / 'notebook-observation.json').read_bytes()).hexdigest())
            with self.assertRaises(ValueError): N.run(request, root / 'adapter-result.json', NotebookDouble)

    def test_private_inputs_are_not_links_or_world_readable_and_duplicate_json_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for mod in (F, N):
                path = root / mod.__name__
                mod.save(path, {'private': 'synthetic'})
                self.assertEqual(json.loads(mod.private_bytes(path)), {'private': 'synthetic'})
                with self.assertRaises(FileExistsError): mod.save(path, {})
                os.chmod(path, 0o644)
                with self.assertRaises(ValueError): mod.private_bytes(path)
                os.chmod(path, 0o600)
                alias = root / (mod.__name__ + '-link'); alias.symlink_to(path)
                with self.assertRaises(ValueError): mod.private_bytes(alias)
                with self.assertRaises(ValueError): mod.unique([('a', 1), ('a', 2)])
                self.assertIsNone(mod.NoRedirect().redirect_request(None))

    def test_files_transport_origin_credentials_and_native_error_bounds(self):
        client = F.Client.__new__(F.Client)
        client.endpoint = 'https://files:8443'; client.origin = F.urllib.parse.urlsplit(client.endpoint)
        client.tokens = {'owner': 'a'*40}; client.opener = Mock()
        self.assertEqual(client.url('/api2/repos/'), 'https://files:8443/api2/repos/')
        self.assertEqual(client.url('https://files:8443/seafhttp/download/x'), 'https://files:8443/seafhttp/download/x')
        for value in ('https://foreign.invalid/a', '//foreign.invalid/a', '/a\n', '/a#fragment', '/a\\b'):
            with self.assertRaises(ValueError): client.url(value)
        response = Mock(); response.code = 201; response.read.return_value = b'{"ok":true}'
        response.__enter__ = Mock(return_value=response); response.__exit__ = Mock(return_value=False)
        client.opener.open.return_value = response
        self.assertEqual(client.api('/api2/test/', 'owner', 'POST', {'a': 'b'}), {'ok': True})
        request = client.opener.open.call_args.args[0]
        self.assertEqual(request.get_header('Authorization'), 'Token ' + 'a'*40)
        self.assertEqual(request.data, b'a=b')
        response.code = 302
        with self.assertRaises(ValueError): client.api('/api2/test/')
        response.read.return_value = b'x'*16777217
        with self.assertRaises(ValueError): client.request('/api2/test/')
        with self.assertRaises(ValueError): client.login({'owner': CREDENTIALS['owner']})
        with self.assertRaises(ValueError): client.login({role: CREDENTIALS['owner'] for role in CREDENTIALS})
        for endpoint in ('http://files:8443', 'https://foreign.invalid', 'https://files:8443/path', 'https://user@files:8443'):
            with self.assertRaises(ValueError): F.Client(endpoint, '/never-read')
            with self.assertRaises(ValueError): N.NotebookClient(endpoint, '/never-read', '/never-read')


class KernelProtocolTests(unittest.TestCase):
    def websocket(self, data):
        socket = Mock(); stream = io.BytesIO(data); socket.recv.side_effect = stream.read
        ws = N.WebSocket.__new__(N.WebSocket); ws.socket = socket; ws.deadline = N.time.monotonic() + 30
        return ws

    def test_websocket_masking_fragments_ping_and_rejected_protocol(self):
        ws = self.websocket(b'\x89\x01x\x01\x04{"a"\x80\x03:1}')
        self.assertEqual(ws.receive(), {'a': 1})
        self.assertEqual(ws.socket.sendall.call_args.args[0][0], 0x8a)
        with patch.object(N.secrets, 'token_bytes', return_value=b'1234'):
            for length in (2, 126, 65536):
                ws.send(b'a'*length)
                wire = ws.socket.sendall.call_args.args[0]
                self.assertTrue(wire[1] & 128)
                self.assertEqual(wire[-1], ord('a') ^ b'1234'[(length-1) % 4])
        for data in (b'\x82\x00', b'\x81\x80', b'\xc1\x00', b'\x88\x00', b'\x89\x7e\x00\x7e', b'\x81\x7f' + struct.pack('!Q', 1048577)):
            with self.subTest(data=data), self.assertRaises(ValueError): self.websocket(data).receive()
        with self.assertRaises(ValueError): self.websocket(b'').read(1)
        ws.deadline = 0
        with self.assertRaises(ValueError): ws.read(1)
        ws.close(); ws.socket.close.assert_called_once()

    def test_native_execution_requires_matching_stream_reply_idle_and_cleans_only_known_kernel(self):
        class Channel:
            def __init__(self, *args): self.events = []; self.closed = False
            def send(self, data):
                message = json.loads(data); parent = {'msg_id': message['header']['msg_id']}
                marker = message['content']['code'][7:-2]
                self.events = [
                    {'parent_header': {'msg_id': 'foreign'}},
                    {'parent_header': parent, 'msg_type': 'stream', 'content': {'name': 'stdout', 'text': marker + '\n'}},
                    {'parent_header': parent, 'msg_type': 'execute_reply', 'content': {'status': 'ok'}},
                    {'parent_header': parent, 'msg_type': 'status', 'content': {'execution_state': 'idle'}}]
            def receive(self): return self.events.pop(0)
            def close(self): self.closed = True
        client = N.NotebookClient.__new__(N.NotebookClient)
        client.endpoint = 'https://notebook:8443'; client.token = 'a'*64; client.tls = object()
        channel = Channel(); client.websocket = lambda *args: channel
        client.api = Mock(side_effect=[{'id': REPO}, None])
        marker = 'p0v3-' + '1'*32
        self.assertEqual(client.execute(marker), marker + '\n')
        self.assertTrue(channel.closed)
        self.assertEqual(client.api.call_args_list[-1].args, ('/api/kernels/' + REPO, 'DELETE'))
        client.api = Mock(side_effect=TimeoutError('unknown kernel creation'))
        with self.assertRaises(TimeoutError): client.execute(marker)
        client.api.assert_called_once()
        with self.assertRaises(ValueError): client.execute('unsafe code')


if __name__ == '__main__':
    unittest.main()

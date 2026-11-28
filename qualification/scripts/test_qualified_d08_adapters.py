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
from unittest.mock import MagicMock, Mock, patch


def module(name):
    path = Path(__file__).parents[1] / 'runners' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


F = module('seafile-native')
N = module('jupyter-notebook-native')
REPO = '12345678-1234-1234-1234-123456789abc'
GENERATION = 'q-0123456789ab'
FILES_ORIGIN = 'https://files.datamancy.net'


def private_root(tmp):
    root = Path(tmp)
    root.chmod(0o700)  # Inherited setgid is not part of the runner's private-dir contract.
    return root
CREDENTIALS = {role: {'username': role + '@localhost.invalid', 'password': role + '-password'}
               for role in ('owner', 'reader', 'outsider')}


class FilesDouble:
    """Client protocol used by exercise(), not an A13 or native sync attestation."""
    def __init__(self, test, root):
        self.test = test
        self.root = root
        self.calls = []
        self.objects = {}
        self.shared = False
        self.tokens = {}

    login = F.Client.login

    def api(self, path, role=None, method='GET', form=None):
        if path == '/api2/auth-token/':
            self.test.assertEqual(('POST', None), (method, role))
            self.test.assertIn(form, CREDENTIALS.values())
            self.calls.append(('login', form['username']))
            return {'token': format(len(self.calls), '040x')}
        self.test.assertEqual(('POST', '/api2/repos/', 'owner'), (method, path, role))
        self.test.assertEqual(form['name'], F.read_json(self.root / 'repository-create-intent.json')['name'])
        self.calls.append(('create',))
        return {'repo_id': REPO}

    def upload(self, repo, filename, payload):
        self.test.assertEqual({'repository': repo, 'filename': filename, 'sha256': hashlib.sha256(payload).hexdigest()},
                              F.read_json(self.root / 'file-upload-intent.json'))
        self.calls.append(('upload',))
        self.objects[filename] = payload
        return filename

    def denied(self, repo, filename, role):
        self.test.assertEqual(REPO, repo)
        self.calls.append(('denial', filename, role))
        return role == 'outsider' or not self.shared

    def share(self, repo, username, grant):
        name = 'reader-grant-intent.json' if grant else 'reader-revoke-intent.json'
        intent = F.read_json(self.root / name)
        self.test.assertEqual((REPO, CREDENTIALS['reader']['username']), (repo, username))
        self.test.assertEqual((repo, username, 'r'), (intent['repository'], intent['reader'], intent['permission']))
        self.test.assertIn(intent['filename'], self.objects)
        self.calls.append(('share', grant))
        self.shared = grant

    def download(self, repo, filename, role='owner'):
        self.test.assertEqual(REPO, repo)
        self.test.assertTrue(role == 'owner' or role == 'reader' and self.shared)
        self.calls.append(('read', filename, role))
        return self.objects[filename]


class NotebookDouble:
    def __init__(self, *args):
        self.calls = []; self.stored = None; self.anonymous_status = 403
    def execute(self, marker):
        self.calls.append(('execute', marker)); return marker + '\n'
    def api(self, path, method='GET', value=None):
        self.calls.append((method, path))
        if method == 'PUT': self.stored = copy.deepcopy(value['content'])
        return {'content': self.stored}
    def request(self, path, method='GET', value=None, authenticated=True):
        self.calls.append(('request', path, method, authenticated))
        return (200, b'') if authenticated else (self.anonymous_status, b'forbidden')


class AdapterTests(unittest.TestCase):
    def request(self, root, service, assertions):
        if service == 'seafile':
            credential = root / 'credentials.json'
            F.save(credential, CREDENTIALS)
            context = {'endpoint': FILES_ORIGIN, 'caFile': '/run/secrets/source-ca.pem', 'caSha256': '1' * 64,
                'bundleSha256': '2' * 64, 'credentialsFile': str(credential),
                'syncCliFile': '/opt/qualified-tools/seafile-v9.0.15/app/seaf-cli',
                'syncDaemonFile': '/opt/qualified-tools/seafile-v9.0.15/bin/seaf-daemon',
                'syncDaemonSha256': '3' * 64, 'syncSearpcModuleSha256': '4' * 64,
                'syncOwnerUsername': CREDENTIALS['owner']['username'], 'qualifiedClientCaddyIp': '10.23.14.7',
                'sourceLeafSha256': '5' * 64, 'canonicalRecipe': 'canonical-shared-core-v3',
                'selectedR9Graph': {'indexSha256': '6' * 64, 'manifestSha256': '7' * 64},
                'manifest': {'path': str(root / 'selected-manifest.json'), 'sha256': '7' * 64, 'runtimeFingerprint': '8' * 64},
                'nativeApi': {'originalHost': 'files-native.datamancy.net', 'port': 443, 'address': '10.23.14.7',
                    'caFile': '/case/owner-proofs/files-native-api-ca.pem', 'caSha256': '9' * 64, 'leafSha256': 'a' * 64,
                    'generationId': GENERATION, 'bundleSha256': '2' * 64}}
        else:
            ca = root / 'ca.pem'
            ca.write_bytes(b'unit-owned trust bytes; no TLS construction at the client factory seam')
            ca.chmod(0o600)
            token = root / 'token'
            token.write_text('a' * 64)
            token.chmod(0o600)
            context = {'endpoint': 'https://notebook:8443', 'caFile': str(ca), 'tokenFile': str(token),
                       'caSha256': hashlib.sha256(ca.read_bytes()).hexdigest(), 'bundleSha256': 'b' * 64}
        return {'schemaVersion': 1, 'invocation': {'invocationId': 'case-unit', 'serviceId': service,
                'surface': 'HEADLESS', 'journey': 'workflow', 'variant': 'NATIVE', 'requiredAssertions': assertions,
                'binding': {'phase': 'INSTALL', 'generationId': GENERATION}}, 'artifactDirectory': str(root), 'context': context,
                'url': None, 'sourceOracle': None}

    def credentials(self, root):
        path = root / 'exercise-credentials.json'
        F.save(path, CREDENTIALS)
        return F.read_json(path)

    def application_conflict(self, client, context, root, repo, filename, baseline, change):
        # Unit-only application response at the native-effect boundary. The real
        # sync implementation (and its provenance gate) is not under test here.
        self.assertEqual(REPO, repo)
        self.assertEqual(root, client.root)
        self.assertEqual(baseline, client.objects[filename])
        edited = hashlib.sha256(b'client-a:' + baseline).digest() * 2048
        self.assertEqual(3, len({baseline, change, edited}))
        conflict = filename[:-4] + ' (conflict).bin'
        client.objects.update({filename: edited, conflict: change})
        return conflict, edited

    def test_files_native_operations_and_restore_no_upload_or_reshare(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = private_root(tmp)
            client = FilesDouble(self, root)
            credentials = self.credentials(root)
            with patch.object(F, 'official_sync_conflict', side_effect=self.application_conflict) as sync:
                assertions, oracle = F.exercise(client, credentials, 'INSTALL', None, {}, root)
            sync.assert_called_once()
            self.assertEqual(dict.fromkeys(('file-bytes', 'sharing-revocation', 'authorization-denial', 'sync-conflict'), True), assertions)
            self.assertEqual(client.calls.count(('upload',)), 1)
            self.assertEqual([call for call in client.calls if call[0] == 'share'], [('share', True), ('share', False)])
            original = copy.deepcopy(oracle)
            F.validate_oracle(original)
            filename, conflict = original['filename'], original['conflictName']
            self.assertEqual(original['sha256'], hashlib.sha256(client.objects[filename]).hexdigest())
            self.assertEqual(original['conflictSha256'], hashlib.sha256(client.objects[conflict]).hexdigest())
            client.calls.clear()
            target = root / 'target'
            target.mkdir(mode=0o700)
            with patch.object(F, 'official_sync_conflict', side_effect=AssertionError('sync replay')):
                restored, unchanged = F.exercise(client, credentials, 'RESTORE', original, {}, target)
            self.assertEqual(original, unchanged)
            self.assertTrue(restored['source-oracle-readback'])
            self.assertTrue(restored['authorization-denial'])
            self.assertEqual([('login', entry['username']) for entry in credentials.values()] + [
                ('denial', filename, 'outsider'), ('denial', filename, 'reader'),
                ('read', filename, 'owner'), ('read', conflict, 'owner')], client.calls)
            self.assertEqual([], list(target.iterdir()))
            for name, assertion in ((filename, 'file-bytes'), (conflict, 'sync-conflict')):
                old = client.objects[name]
                client.objects[name] = bytes([old[0] ^ 1]) + old[1:]
                failed, _ = F.exercise(client, credentials, 'RESTORE', original)
                self.assertFalse(failed[assertion])
                self.assertFalse(failed['source-oracle-readback'])
                client.objects[name] = old
            client.shared = True
            failed, _ = F.exercise(client, credentials, 'RESTORE', original)
            self.assertFalse(failed['sharing-revocation'])
            self.assertFalse(failed['source-oracle-readback'])
            with self.assertRaises(ValueError): F.exercise(client, credentials, 'RESTORE', {**original, 'filename': '../escape'})
            with self.assertRaises(ValueError): F.exercise(client, credentials, 'unknown', None)
            with self.assertRaises(ValueError): F.exercise(client, credentials, 'INSTALL', original)
            denied_root = root / 'outsider-granted'
            denied_root.mkdir(mode=0o700)
            client = FilesDouble(self, denied_root)
            client.denied = lambda *args: False
            with patch.object(F, 'official_sync_conflict', side_effect=self.application_conflict):
                with self.assertRaisesRegex(ValueError, 'Outsider obtained'):
                    F.exercise(client, credentials, 'INSTALL', None, {}, denied_root)
            self.assertFalse(any(call[0] == 'share' for call in client.calls))

    def test_files_selected_context_without_qclient_never_has_a_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = private_root(tmp)
            request = self.request(root, 'seafile', ['file-bytes', 'sharing-revocation', 'authorization-denial', 'sync-conflict'])
            factory = Mock(side_effect=AssertionError('client before native admission'))
            result = root / 'adapter-result.json'
            with self.assertRaisesRegex(ValueError, 'one owned original-host QClient'):
                F.run(request, result, factory)
            self.assertFalse(result.exists())
            self.assertFalse((root / 'files-intent.json').exists())
            self.assertFalse((root / 'files-observation.json').exists())
            original = {'invocationId': 'case-unit', 'assertions': {'sync-conflict': False}}
            digest = F.save(result, original)
            self.assertEqual(original, F.read_json(result))
            with self.assertRaisesRegex(ValueError, 'Fresh result path'):
                F.run(request, result, factory)
            self.assertEqual(digest, hashlib.sha256(result.read_bytes()).hexdigest())
            factory.assert_not_called()

    def test_files_failed_semantics_stay_false_in_invocation_bound_result(self):
        # Post-admission serialization only. Neither a QClient nor a successful app journey is simulated.
        with tempfile.TemporaryDirectory() as tmp:
            root = private_root(tmp)
            request = self.request(root, 'seafile', ['file-bytes', 'sync-conflict'])
            result = root / 'adapter-result.json'
            with patch.object(F, 'admitted_native_client') as admission, \
                    patch.object(F, 'exercise', return_value=({'file-bytes': True}, {'unit': 'incomplete'})) as exercise:
                self.assertFalse(F.run(request, result, Mock()))
                admission.assert_called_once_with(request)
                actual = F.read_json(result)
                self.assertEqual(actual['invocationId'], request['invocation']['invocationId'])
                self.assertEqual(actual['assertions'], {'file-bytes': True, 'sync-conflict': False})
                artifact = root / 'files-observation.json'
                self.assertEqual(F.read_json(artifact), {k: actual[k] for k in ('assertions', 'invocationId', 'oracle')})
                self.assertEqual(actual['artifacts'], {artifact.name: hashlib.sha256(artifact.read_bytes()).hexdigest()})
                with self.assertRaisesRegex(ValueError, 'Fresh result path'):
                    F.run(request, result, Mock())
                with self.assertRaises(FileExistsError): F.run(request, root / 'other-result.json', Mock())
                exercise.assert_called_once()

    def test_files_uncertain_upload_retains_intent_without_retry_or_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = private_root(tmp)
            credentials = self.credentials(root)
            client = FilesDouble(self, root)
            def lost_ack(repo, filename, payload):
                self.assertEqual({'repository': repo, 'filename': filename, 'sha256': hashlib.sha256(payload).hexdigest()},
                                 F.read_json(root / 'file-upload-intent.json'))
                raise TimeoutError('ambiguous')

            client.upload = Mock(side_effect=lost_ack)
            with patch.object(F, 'official_sync_conflict', side_effect=AssertionError('sync after lost upload')) as sync:
                with self.assertRaises(TimeoutError):
                    F.exercise(client, credentials, 'INSTALL', None, {}, root)
                client.upload.assert_called_once()
                repo, filename, payload = client.upload.call_args.args
                self.assertEqual({'repository': repo, 'filename': filename, 'sha256': hashlib.sha256(payload).hexdigest()},
                                 F.read_json(root / 'file-upload-intent.json'))
                with self.assertRaises(FileExistsError):
                    F.exercise(client, credentials, 'INSTALL', None, {}, root)
                client.upload.assert_called_once()
                sync.assert_not_called()
            self.assertEqual(1, client.calls.count(('create',)))
            self.assertFalse((root / 'files-observation.json').exists())
            self.assertFalse((root / 'adapter-result.json').exists())

    def test_notebook_saved_output_is_original_and_restore_does_not_rewrite(self):
        client = NotebookDouble()
        assertions, oracle = N.exercise(client, 'INSTALL', None)
        self.assertTrue(all(assertions.values()))
        client.calls.clear()
        assertions, same = N.exercise(client, 'RESTORE', oracle)
        self.assertEqual(same, oracle); self.assertTrue(assertions['source-oracle-readback'])
        self.assertFalse(any(call[0] == 'PUT' for call in client.calls))
        fresh_markers = [call[1] for call in client.calls if call[0] == 'execute']
        self.assertEqual(1, len(fresh_markers))
        self.assertNotEqual(fresh_markers[0], oracle['marker'])
        path = '/api/contents/' + oracle['filename']
        self.assertEqual([('GET', path), ('execute', fresh_markers[0]), ('request', path, 'GET', False)], client.calls)
        self.assertTrue(assertions['authorization-denial'])
        client.anonymous_status = 200
        self.assertFalse(N.exercise(client, 'RESTORE', oracle)[0]['authorization-denial'])
        client.stored['cells'][0]['outputs'][0]['text'] = 'tampered'
        self.assertFalse(N.exercise(client, 'RESTORE', oracle)[0]['saved-notebook'])
        with self.assertRaises(ValueError): N.exercise(client, 'RESTORE', {**oracle, 'filename': '../other'})

    def test_notebook_runner_binding_and_missing_recovery_attestation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = private_root(tmp)
            request = self.request(root, 'jupyter-notebook', ['kernel-execution', 'saved-notebook', 'authorization-denial', 'restore-isolation'])
            factory = Mock(side_effect=NotebookDouble)
            bad = copy.deepcopy(request)
            bad['context']['caSha256'] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'authenticated C1 trust'):
                N.run(bad, root / 'adapter-result.json', factory)
            factory.assert_not_called()
            self.assertFalse((root / 'notebook-intent.json').exists())
            self.assertFalse(N.run(request, root / 'adapter-result.json', factory))
            factory.assert_called_once_with(*(request['context'][key] for key in ('endpoint', 'caFile', 'tokenFile')))
            self.assertEqual({'invocationId': 'case-unit', 'phase': 'INSTALL'}, N.load(root / 'notebook-intent.json'))
            result = N.load(root / 'adapter-result.json')
            self.assertEqual('case-unit', result['invocationId'])
            self.assertTrue(result['assertions']['authorization-denial'])
            self.assertFalse(result['assertions']['restore-isolation'])
            self.assertTrue(result['assertions']['kernel-execution'])
            self.assertEqual(result['artifacts']['notebook-observation.json'], hashlib.sha256((root / 'notebook-observation.json').read_bytes()).hexdigest())
            with self.assertRaises(ValueError): N.run(request, root / 'adapter-result.json', NotebookDouble)

    def test_selected_managed_notebook_requires_custody_and_pre_run_restore_receipt(self):
        # Selected Hub path: exercise the real account/custody and startup readers;
        # no Hub session, standalone token or synthetic predecessor success.
        with tempfile.TemporaryDirectory() as tmp:
            root = private_root(tmp)
            required = ['kernel-execution', 'saved-notebook', 'authorization-denial']
            request = self.request(root, 'jupyter-notebook', required)
            origin = 'https://notebooks.datamancy.net/'
            context = {'managedHub': True, 'endpoint': origin, 'origin': origin}
            request['context'] = context

            def save_pin(file_key, pin_key, name, value):
                loc = root / name
                context[file_key] = str(loc)
                context[pin_key] = N.save(loc, value)
                return loc

            accounts = save_pin('hubAccountFile', 'hubAccountSha256', 'accounts.json',
                {role: hex(index)[2:] * 64 for index, role in enumerate(('alice', 'bob', 'outsider'), 1)})
            for user in ('Alice', 'Bob'):
                save_pin('hub' + user + 'EpisodeFile', 'hub' + user + 'EpisodeSha256', user + '.json', {'unit': user})
                home = root / user
                home.mkdir(mode=0o700)
                context[user.lower() + 'HomeReadOnlyPath'] = str(home)
            db = root / 'hub.sqlite'
            db.write_bytes(b'unit Hub DB pin, never opened as a database')
            db.chmod(0o600)
            context.update(hubDatabaseReadOnlyFile=str(db), hubDatabaseSha256=hashlib.sha256(db.read_bytes()).hexdigest())
            save_pin('hubOwnerVolumeCustodyFile', 'hubOwnerVolumeCustodySha256', 'custody.json',
                {'schemaVersion': 1, 'generation': GENERATION, 'member': GENERATION + '-v2',
                 'runtimeFingerprint': '4' * 64, 'volumes': ['hub', 'alice', 'bob'],
                 'aliceHome': context['aliceHomeReadOnlyPath'], 'bobHome': context['bobHomeReadOnlyPath'],
                 'hubDatabaseSha256': context['hubDatabaseSha256'],
                 'aliceEpisodeSha256': context['hubAliceEpisodeSha256'], 'bobEpisodeSha256': context['hubBobEpisodeSha256']})
            result = root / 'managed-result.json'
            factory = Mock(side_effect=AssertionError('standalone client used by selected Hub'))
            account_pin = context['hubAccountSha256']
            context['hubAccountSha256'] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'Hub account, DB or episode proof bytes changed'):
                N.run(request, result, factory)
            context['hubAccountSha256'] = account_pin
            self.assertEqual({'alice', 'bob', 'outsider'}, set(N.load(accounts)))
            request['invocation']['binding']['phase'] = 'RESTORE'
            request['invocation']['requiredAssertions'] += ['source-oracle-readback', 'restore-isolation', 'bootstrap-not-replayed']
            request['sourceOracle'] = {'browserSource': {'notebookName': 'p0v3-' + 'a' * 24 + '.ipynb',
                'rawSha256': '1' * 64, 'cellId': 'original-cell', 'sourceCode': 'print(sum(range(11)))',
                'output': '55', 'executionCount': 1, 'owner': 'alice', 'otherUser': 'bob', 'deniedUser': 'outsider'},
                'nativeKernelMarker': 'p0v3-' + 'b' * 32, 'nativeOutputSha256': '2' * 64}
            save_pin('sourceOracleFile', 'sourceOracleFileSha256', 'source-oracle.json', request['sourceOracle'])
            context['effectiveCredentialRevisionHeadSha256'] = '5' * 64
            save_pin('restoreStartupReceiptFile', 'restoreStartupReceiptSha256', 'startup.json',
                {'schemaVersion': 1, 'serviceId': 'jupyter-notebook', 'variant': 'NATIVE',
                 'sourceGeneration': 'q-fedcba987654', 'targetGeneration': GENERATION, 'snapshotId': '6' * 32,
                 'sourceOracleSha256': context['sourceOracleFileSha256'],
                 'effectiveCredentialRevisionHeadSha256': context['effectiveCredentialRevisionHeadSha256'],
                 'sourceHeldProofSha256': '7' * 64, 'importProofSha256': '8' * 64, 'isolationProofSha256': '9' * 64,
                 'privateRunningProofSha256': 'a' * 64, 'readinessProofSha256': 'b' * 64,
                 'nativeInitializerResults': {'unwanted-init': 'scheduled'}})
            startup_pin = context['restoreStartupReceiptSha256']
            context['restoreStartupReceiptSha256'] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'Unbound startup receipt bytes'):
                N.run(request, result, factory)
            context['restoreStartupReceiptSha256'] = startup_pin
            with self.assertRaisesRegex(ValueError, 'initializer was scheduled'):
                N.run(request, result, factory)
            factory.assert_not_called()
            self.assertFalse((root / 'notebook-kernel-intent.json').exists())
            self.assertFalse(result.exists())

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
            duplicate = root / 'credentials-duplicate.json'
            duplicate.write_bytes(b'{"owner": {}, "owner": {}}')
            duplicate.chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'Duplicate JSON field'):
                F.read_json(duplicate)
            token = root / 'short-token'
            token.write_bytes(b'short')
            token.chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'Invalid scoped notebook token'):
                N.NotebookClient('https://notebook:8443', root / 'unused-ca', token)

    def test_files_transport_origin_credentials_and_native_error_bounds(self):
        client = F.Client.__new__(F.Client)
        client.endpoint = FILES_ORIGIN
        client.origin = F.urllib.parse.urlsplit(client.endpoint)
        client.tokens = {'owner': 'a' * 40}
        client.opener = MagicMock()
        client.scoped = None
        client.api_tls = object()
        client.api_pin = {'address': '10.23.14.7', 'leafSha256': hashlib.sha256(b'original leaf').hexdigest()}
        self.assertEqual(client.url('/api2/repos/'), FILES_ORIGIN + '/api2/repos/')
        transfer = FILES_ORIGIN + '/seafhttp/download/x'
        self.assertEqual(client.url(transfer), transfer)
        for value in ('https://foreign.invalid/a', '//foreign.invalid/a', '/a\n', '/a#fragment', '/a\\b'):
            with self.assertRaises(ValueError): client.url(value)
        conn = Mock()
        conn.sock.getpeercert.return_value = b'original leaf'
        response = conn.getresponse.return_value
        response.status = 201
        response.read.return_value = b'{"ok":true}'
        with patch.object(F._a08, '_PinnedConnection', return_value=conn) as dial:
            for path in (FILES_ORIGIN + '/api2/test/', 'https://foreign.invalid/api2/test/', '/accounts/login/'):
                with self.assertRaises(ValueError): client.api(path, 'owner')
            dial.assert_not_called()
            self.assertEqual(client.api('/api2/test/', 'owner', 'POST', {'a': 'b'}), {'ok': True})
            dial.assert_called_once_with('files-native.datamancy.net', 443, client.api_tls, '10.23.14.7')
            conn.request.assert_called_once_with('POST', '/api2/test/', b'a=b', {
                'Authorization': 'Token ' + 'a' * 40, 'Content-Type': 'application/x-www-form-urlencoded'})
            conn.close.assert_called_once()
            response.status = 302
            with self.assertRaisesRegex(ValueError, 'Native Seafile API failed'): client.api('/api2/test/')
            response.status = 200
            response.read.return_value = b'x' * 16777217
            with self.assertRaisesRegex(ValueError, 'exceeded bound'): client.request('/api2/test/')
            response.read.assert_called_with(16777217)
            conn.request.reset_mock()
            conn.sock.getpeercert.return_value = b'foreign leaf'
            with self.assertRaisesRegex(ValueError, 'SNI leaf changed'): client.api('/api2/test/', 'owner')
            conn.request.assert_not_called()
        signed = client.opener.open.return_value
        signed.code, signed.read.return_value = 200, b'original transfer bytes'
        self.assertEqual((200, b'original transfer bytes'), client.request(transfer, 'owner'))
        self.assertIsNone(client.opener.open.call_args.args[0].get_header('Authorization'))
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

"""A08 client source-only failure and no-replay regression tests (not executed in this run)."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
import zipfile


def sibling(name):
    spec = importlib.util.spec_from_file_location('a08_test_' + name.replace('-', '_'), Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


_native = sibling('seafile-native.py')
_browser = sibling('huly-browser.py')
_huly_native = sibling('huly-native.py')
_office = sibling('onlyoffice-android.py')
_office_browser = sibling('onlyoffice-browser.py')
_office_native = sibling('onlyoffice-native.py')
_guard_path = Path(__file__).resolve().parents[2] / 'platform/src/main/resources/runtime/office-callback-guard.py'
_guard_spec = importlib.util.spec_from_file_location('a08_office_native_guard', _guard_path)
_guard = importlib.util.module_from_spec(_guard_spec); _guard_spec.loader.exec_module(_guard)
_a08 = sibling('a08_collaboration.py')


class NativeSeafileNoReplayTest(unittest.TestCase):
    def test_unknown_upload_ack_cannot_retry_or_create_source_oracle(self):
        class LostAck:
            def __init__(self):
                self.attempts = 0
            def login(self, credentials):
                self.credentials = credentials
            def api(self, path, role, method, form):
                return {'repo_id': '11111111-1111-4111-8111-111111111111'}
            def upload(self, *args, **kwargs):
                self.attempts += 1
                raise TimeoutError('native send may have committed; no retry allowed')
        client = LostAck()
        with tempfile.TemporaryDirectory(prefix='seafile-lost-ack-') as temporary:
            root = Path(temporary); root.chmod(0o700)
            with self.assertRaises(TimeoutError):
                _native.exercise(client, {'owner': {'username': 'owner@localhost.invalid', 'password': 'secret'}},
                                 'INSTALL', None, {}, str(root))
            self.assertEqual(client.attempts, 1)
            self.assertTrue((root / 'repository-create-intent.json').is_file())
            self.assertFalse((root / 'oracle.json').exists())
            with self.assertRaises((FileExistsError, _native.Refusal)):
                _native.exercise(client, {'owner': {'username': 'owner@localhost.invalid', 'password': 'secret'}},
                                 'INSTALL', None, {}, str(root))
            self.assertEqual(client.attempts, 1)

    def test_native_seafile_rejects_hash_shaped_fabricated_qclient_proof_before_login_or_write(self):
        with tempfile.TemporaryDirectory(prefix='seafile-qclient-fake-') as temporary:
            root = Path(temporary)
            os.chmod(root, 0o700)
            context = dict(endpoint='https://files.datamancy.net', caFile='/run/secrets/source-ca.pem',
                credentialsFile=str(root / 'private.json'),
                syncCliFile='/opt/qualified-tools/seafile-v9.0.15/app/seaf-cli',
                syncDaemonFile='/opt/qualified-tools/seafile-v9.0.15/bin/seaf-daemon',
                syncDaemonSha256='a' * 64, syncSearpcModuleSha256='b' * 64,
                syncOwnerUsername='owner@localhost.invalid', qualifiedClientCaddyIp='10.203.0.5',
                sourceLeafSha256='c' * 64)
            request = {'schemaVersion': 1, 'url': context['endpoint'], 'context': context,
                'artifactDirectory': str(root), 'sourceOracle': None,
                'invocation': {'serviceId': 'seafile', 'surface': 'HEADLESS', 'variant': 'NATIVE',
                    'journey': 'workflow', 'invocationId': 'seafile-native-fake',
                    'binding': {'phase': 'INSTALL', 'generationId': 'q-012345abcdef'},
                    'requiredAssertions': ['sync-conflict']}}
            class ForbiddenClient:
                def __init__(self, *args, **kwargs): raise AssertionError('Client constructed before native gate')
            with self.assertRaises(_native.Refusal):
                _native.run(request, root / 'adapter-result.json', client_factory=ForbiddenClient)
            self.assertFalse((root / 'files-intent.json').exists())

    def test_duplicate_server_rename_is_not_a_sync_conflict(self):
        client = _native.Client.__new__(_native.Client)  # Inert test seam, no TCP or secret input.
        original = 'p0v3-' + 'a' * 32 + '.bin'
        client.api = lambda *args: 'https://files.datamancy.net/upload-link/?token=unit-only'
        client.request = lambda *args, **kwargs: (200, json.dumps([{'name':
            'p0v3-' + 'a' * 32 + ' (1).bin'}]).encode())
        with self.assertRaises(_native.Refusal):
            client.upload('11111111-1111-4111-8111-111111111111', original, b'unit data', collision=True)
        client.request = lambda *args, **kwargs: (200, json.dumps([{'name': original}]).encode())
        with self.assertRaises(_native.Refusal):
            client.upload('11111111-1111-4111-8111-111111111111', original, b'unit data', collision=True)

    def test_native_seafile_conflict_requires_two_official_sync_devices_not_rest_duplicate(self):
        from unittest import mock
        class Client:
            def __init__(self): self.uploads = []; self.tokens = {}
            def login(self, credentials): self.tokens['owner'] = 'a' * 40
            def api(self, path, role=None, method='GET', form=None):
                return {'repo_id': '11111111-1111-4111-8111-111111111111'}
            def upload(self, repo, filename, payload, collision=False):
                self.uploads.append((filename, payload, collision)); return filename
            def download(self, repo, filename, role='owner'):
                return self.head if filename == self.filename else self.second
            def denied(self, repo, filename, role): return True
            def share(self, repo, username, grant): return None
        client = Client()
        def genuine(client_, context, evidence, repo, filename, baseline, change):
            self.assertIs(client_, client)
            self.assertEqual(len(client_.uploads), 1)
            self.assertFalse(client_.uploads[0][2])
            client_.filename = filename
            client_.head = b'first-native:' + baseline[13:]
            client_.second = change
            return filename[:-4] + ' (conflicted copy).bin', client_.head
        credentials = {role: {'username': role + '@localhost.invalid', 'password': 'private'}
            for role in ('owner', 'reader', 'outsider')}
        with tempfile.TemporaryDirectory(prefix='seafile-sync-test-') as temporary:
            root = Path(temporary); root.chmod(0o700)
            with mock.patch.object(_native, 'official_sync_conflict', side_effect=genuine) as sync:
                assertions, oracle = _native.exercise(client, credentials, 'INSTALL', None, {}, str(root))
            self.assertEqual(sync.call_count, 1)
        self.assertEqual(len(client.uploads), 1)
        self.assertTrue(assertions['sync-conflict'])
        self.assertEqual(oracle['conflictSha256'], hashlib.sha256(client.second).hexdigest())

    def test_foreign_original_oracle_cannot_replace_native_id_or_conflict(self):
        original = {'repository': '11111111-1111-4111-8111-111111111111',
                    'filename': 'p0v3-' + 'a' * 32 + '.bin', 'sha256': 'b' * 64,
                    'bytes': 65536, 'readerRevoked': True,
                    'conflictName': 'p0v3-' + 'a' * 32 + ' (conflict).bin', 'conflictSha256': 'c' * 64}
        _native.validate_oracle(original)
        for change in ({'conflictName': original['filename']}, {'sha256': 'not-a-digest'},
                       {'readerRevoked': False}, {'repository': '../foreign'}):
            with self.assertRaises(_native.Refusal):
                _native.validate_oracle(original | change)


class RealClientEntryDenialTest(unittest.TestCase):
    def test_huly_original_workspace_exact_public_permalink_only(self):
        fixture = {'workspaceName': 'p0v3-' + 'a' * 24,
                   'workspaceId': 'aaabbbcccddd', 'workspaceUrl': 'synthetic-workspace',
                   'issueTitle': 'Private issue ' + 'b' * 24,
                   'issueDescription': 'Synthetic native Huly description ' + 'b' * 24,
                   'readerMarker': 'Reader collaboration ' + 'b' * 24,
                   'issuePermalink': 'https://work.datamancy.net/workbench/synthetic-workspace/tracker/one',
                   'owner': 'owner@localhost.invalid', 'reader': 'reader@localhost.invalid',
                   'outsider': 'outsider@localhost.invalid'}
        _browser.validate(fixture)
        for address in ('https://evil.invalid/workbench/synthetic-workspace/tracker/one',
                        'https://work.datamancy.net/workbench/other/tracker/one',
                        'https://work.datamancy.net/workbench/synthetic-workspace/tracker/one?token=exfil'):
            with self.assertRaises(_browser._a08.A08Refused):
                _browser.validate(fixture | {'issuePermalink': address})

    def test_huly_native_membership_must_denounce_outsider_in_real_account_rpc(self):
        source = {'owner': 'owner@localhost.invalid', 'reader': 'reader@localhost.invalid',
                  'outsider': 'outsider@localhost.invalid', 'workspaceUrl': 'original-workspace'}
        class NativeAccounts:
            def __init__(self): self.calls = []
            def request(self, method, path, body, headers):
                self.calls.append((method, path, json.loads(body)['method']))
                if json.loads(body)['method'] == 'login':
                    return 200, b'{"result":{"token":"scoped-native-account-token"}}', ()
                if 'outsider' in headers.get('Authorization', ''):
                    return 200, b'{"error":{"code":"accounts:Forbidden"}}', ()
                return 200, b'{"error":{"code":"accounts:Forbidden"}}', ()
        backend = NativeAccounts()
        with self.assertRaises(_huly_native._a08.A08Refused):
            _huly_native.account(backend, 'owner',
                {'email': source['owner'], 'password': 'a' * 64}, source)
        self.assertEqual([entry[2] for entry in backend.calls], ['login', 'selectWorkspace'])
        self.assertEqual(_huly_native.canonical_podman()[0:4], ['sudo', '-n', 'podman', '--remote=false'])

    def test_onlyoffice_original_docx_is_real_bounded_ooxml_not_a_health_stub(self):
        original = _office_browser.source_docx()
        self.assertIn('Original synthetic private Office document.', _office_browser.docx_text(original))
        with self.assertRaises((zipfile.BadZipFile, _office_browser._a08.A08Refused)):
            _office_browser.docx_text(b'not a docx')
        with self.assertRaises(_office_browser._a08.A08Refused):
            _office_browser.validate({'documentId': 'fabricated', 'documentSha256': 'a' * 64})

    def test_native_office_callback_key_is_body_semantic_and_wrong_purpose_refused(self):
        body = {'key': 'p0v3-guard-' + 'a' * 24, 'status': 1}
        secret = 'f' * 64  # Test-only synthetic password, not an APK digest/signer or live secret.
        signed = _office_native.signed(body, secret)
        key, seconds = _guard.validate_callback('', signed, secret, __import__('time').time())
        self.assertEqual(key, _office_native.operation_key(body))
        self.assertGreater(seconds, 0)
        with self.assertRaises(ValueError):
            _guard.validate_callback('', _office_native.signed(body, secret, 'convert'),
                                     secret, __import__('time').time())
        with self.assertRaises(ValueError):
            _guard.validate_callback('', b'{"key":"unsigned","status":1}', secret,
                                     __import__('time').time())

    def test_office_readonly_collector_refuses_caller_chosen_ledger_without_querying(self):
        with tempfile.TemporaryDirectory(prefix='office-foreign-ledger-') as temporary:
            foreign = Path(temporary) / 'office-callbacks.sqlite3'
            foreign.write_bytes(b'foreign')
            with self.assertRaises(ValueError):
                _guard.CallbackLedger(str(foreign)).observe_readonly('office-callback-v2:' + 'a' * 64)
            with self.assertRaises(ValueError):
                _guard.CallbackLedger().observe_readonly('office-callback-v2:foreign')

    def test_onlyoffice_unverified_official_android_apk_blocks_before_device_effect(self):
        # The adapter reads only the candidate catalog, never a caller-selected catalog path.
        with self.assertRaises(_office._device._native.Refusal):
            _office.provenance({'android': {'packageName': 'unverified.foreign.app',
                                            'apkSha256': '0' * 64}}, 34)


if __name__ == '__main__':
    unittest.main()

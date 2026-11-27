"""Source-only fault fixtures; no emulator, app, network, container or signed producer."""
import importlib.util
import json
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET


def load(name):
    spec = importlib.util.spec_from_file_location('files_phase_' + name.replace('-', '_'),
        Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


files = load('seafile-native')
seadroid = load('seafile-android')
office = load('onlyoffice-android')


class FilesPhaseFaults(unittest.TestCase):
    def test_seafile_native_api_requires_selected_private_issuer_not_group_host(self):
        pin = {'originalHost': 'files-native.datamancy.net', 'port': 443,
               'address': '10.23.14.7', 'caFile': '/case/owner-proofs/files-native-api-ca.pem',
               'caSha256': 'a' * 64, 'leafSha256': 'b' * 64,
               'generationId': 'q-012345abcdef', 'bundleSha256': 'c' * 64}
        scope = {'nativeApi': pin, 'bundleSha256': pin['bundleSha256']}
        self.assertEqual(files.native_api_authority(scope, 'INSTALL'), pin)
        for changed in ({}, {'nativeApi': {**pin, 'originalHost': 'files.datamancy.net'},
                            'bundleSha256': pin['bundleSha256']},
                        {'nativeApi': {**pin, 'address': '8.8.8.8'},
                         'bundleSha256': pin['bundleSha256']},
                        {'nativeApi': {**pin, 'caSha256': 'foreign'},
                         'bundleSha256': pin['bundleSha256']},
                        {'nativeApi': {**pin, 'address': '10.23.14.8'},
                         'bundleSha256': 'd' * 64}):
            with self.subTest(changed=changed), self.assertRaises(files.Refusal):
                files.native_api_authority(changed, 'INSTALL')
        with self.assertRaises(files.Refusal):
            files.native_api_authority(scope, 'RESTORE')
        restored = {'nativeApi': {**pin, 'isolationProofSha256': 'e' * 64},
                    'bundleSha256': pin['bundleSha256'], 'targetIsolationProofSha256': 'e' * 64}
        self.assertEqual(files.native_api_authority(restored, 'RESTORE')['address'], '10.23.14.7')
        with self.assertRaises(files.Refusal):
            files.native_api_authority({**restored, 'targetIsolationProofSha256': 'f' * 64}, 'RESTORE')

    def test_seafile_api_token_never_sent_to_group_or_foreign_host(self):
        client = files.Client.__new__(files.Client)
        client.endpoint = 'https://files.datamancy.net'
        client.origin = files.urllib.parse.urlsplit(client.endpoint)
        client.api_pin = {'address': '10.23.14.7', 'leafSha256': hashlib.sha256(b'leaf').hexdigest()}
        client.api_tls = object(); client.scoped = None
        client.tokens = {'owner': 'a' * 40}
        class Socket:
            def getpeercert(self, binary_form):
                assert binary_form
                return b'leaf'
        class Connection:
            sock = Socket()
            def connect(self): pass
            def request(self, method, path, body, headers):
                self_test.assertEqual(path, '/api2/auth-token/')
                self_test.assertEqual(headers['Authorization'], 'Token ' + 'a' * 40)
            def getresponse(self):
                return type('Response', (), {'status': 200, 'read': lambda _self, size: b'{}'})()
            def close(self): pass
        self_test = self
        with patch.object(files._a08, '_PinnedConnection', side_effect=lambda host, port, tls, ip:
                Connection() if (host, port, ip) == ('files-native.datamancy.net', 443, '10.23.14.7')
                else self.fail('API dialed GROUP or foreign host')) as dial:
            self.assertEqual(client.request('/api2/auth-token/', 'owner')[0], 200)
            dial.assert_called_once()
        with self.assertRaises(files.Refusal):
            client.request('https://unrelated.invalid/api2/auth-token/', 'owner')
        with self.assertRaises(files.Refusal):
            client.request('https://files.datamancy.net/api2/auth-token/', 'owner')
        with self.assertRaises(files.Refusal):
            client.request('/accounts/login/', 'owner')

    def test_seafile_android_refuses_unissued_device_revision_without_adb(self):
        request = {'schemaVersion': 1, 'invocation': {'serviceId': 'seafile',
            'surface': 'ANDROID', 'variant': 'API34',
            'invocationId': 'case-00000000-0000-4000-8000-000000000001',
            'binding': {'phase': 'RESTORE', 'generationId': 'q-012345abcdef'}},
            'context': {'android': {'packageName': seadroid.PACKAGE, 'api': 34},
                'origin': 'https://files.datamancy.net/',
                'deviceAccountRevisionProofSha256': 'a' * 64},
            'url': 'https://files.datamancy.net/'}
        with patch.object(seadroid, 'adb', side_effect=AssertionError('guest used before source gate')) as adb:
            with self.assertRaisesRegex(seadroid._native.Refusal, 'unissued device revision'):
                seadroid.execute(request)
            adb.assert_not_called()

    def test_seafile_guest_owner_gate_binds_exact_invocation_without_adb(self):
        invocation = {'invocationId': 'seafile-case-123', 'binding': {'generationId': 'q-012345abcdef'}}
        context = {'caSha256': 'c' * 64}
        gate = {'invocationId': invocation['invocationId'], 'containerId': 'a' * 64,
                'ownerBridgeSha256': 'b' * 64}
        trust = {'invocationId': invocation['invocationId'], 'generationId': 'q-012345abcdef',
                 'caSha256': context['caSha256'], 'ownerBridgeSha256': gate['ownerBridgeSha256'],
                 'ownerAdoptionSha256': 'd' * 64}
        receipts = {Path('/case/qualification-guest-gate.json'): gate,
                    Path('/case/qualification-guest-trust-gate.json'): trust}
        def owned(path, maximum):
            self.assertEqual(maximum, 65536)
            return receipts[path]
        with patch.object(seadroid._a08, 'read_json', side_effect=owned), \
             patch.object(seadroid, 'adb', side_effect=AssertionError('premature ADB')) as adb:
            seadroid.guest_admission(context, invocation, '/case')
            for changed in (dict(gate, invocationId='foreign'),
                            dict(gate, ownerBridgeSha256='unissued'),
                            dict(gate, extra='foreign')):
                receipts[Path('/case/qualification-guest-gate.json')] = changed
                with self.assertRaises(seadroid._native.Refusal):
                    seadroid.guest_admission(context, invocation, '/case')
            receipts[Path('/case/qualification-guest-gate.json')] = gate
            for changed in (dict(trust, caSha256='e' * 64),
                            dict(trust, ownerAdoptionSha256='foreign'),
                            dict(trust, generationId='other'), dict(trust, extra='foreign')):
                receipts[Path('/case/qualification-guest-trust-gate.json')] = changed
                with self.assertRaises(seadroid._native.Refusal):
                    seadroid.guest_admission(context, invocation, '/case')
            with self.assertRaises(seadroid._native.Refusal):
                seadroid.guest_admission(context, invocation, '/foreign')
            adb.assert_not_called()

    def test_office_android_missing_or_foreign_package_refuses_before_adb(self):
        with patch.object(office, 'adb', side_effect=AssertionError('device effect before package gate')) as adb:
            for android in ({}, {'packageName': 'com.foreign.app', 'apkSha256': 'a' * 64},
                            {'packageName': 'com.onlyoffice.documents'},
                            {'packageName': 'com.onlyoffice.documents', 'apkSha256': 'a' * 64}):
                with self.subTest(android=android), self.assertRaises(office._device._native.Refusal):
                    office.provenance({'android': android}, 34)
            adb.assert_not_called()

    def test_seafile_create_and_share_have_durable_pre_effect_intents(self):
        repo = 'a' * 8 + '-aaaa-aaaa-aaaa-' + 'a' * 12

        class Client:
            def login(self, accounts):
                self.accounts = accounts
            def api(self, path, role, method, form):
                self.root = Path(root)
                self_test.assertTrue((self.root / 'repository-create-intent.json').is_file())
                return {'repo_id': repo}
            def upload(self, repo_id, filename, payload):
                self_test.assertTrue((self.root / 'file-upload-intent.json').is_file())
                self.original = payload
                return filename
            def download(self, repo_id, filename, role='owner'):
                return self.conflict if 'conflict' in filename else self.original
            def denied(self, repo_id, filename, role):
                if role == 'reader':
                    self_test.assertTrue((self.root / 'reader-revoke-intent.json').is_file())
                return True
            def share(self, repo_id, username, grant):
                name = 'reader-grant-intent.json' if grant else 'reader-revoke-intent.json'
                self_test.assertTrue((self.root / name).is_file())

        self_test = self
        with TemporaryDirectory() as root:
            client = Client()
            with patch.object(files.secrets, 'token_bytes', side_effect=lambda n: bytes([65 if not hasattr(client, 'original') else 66]) * n), \
                 patch.object(files, 'official_sync_conflict', side_effect=lambda c, *_: (
                     setattr(c, 'conflict', b'B' * 65536) or 'p0v3-' + 'f' * 32 + ' conflict.bin', c.original)):
                assertions, original = files.exercise(client,
                    {'owner': {'username': 'owner@localhost.invalid'},
                     'reader': {'username': 'reader@localhost.invalid'}},
                    'INSTALL', None, {}, root)
            self.assertTrue(all(assertions.values()))
            self.assertEqual(original['repository'], repo)

    def test_office_android_requires_app_owned_two_marker_readback(self):
        oracle = {'documentName': 'p0v3-' + 'a' * 32 + '.docx',
                  'ownerMarker': 'Native owner edit ' + 'a' * 24,
                  'editorMarker': 'Native second editor ' + 'b' * 24}
        def node(text, package='com.onlyoffice.documents'):
            return ET.Element('node', {'package': package, 'text': text})
        owned = [node(oracle['documentName']), node('Home'),
                 node(oracle['ownerMarker']), node(oracle['editorMarker'])]
        office.editor_readback(owned, oracle)
        with self.assertRaises(ValueError):
            office.editor_readback(owned[:-1], oracle)
        with patch.object(office, 'ui', return_value=[node('Home', 'com.foreign.app')]), \
             patch.object(office, 'adb', side_effect=AssertionError('foreign app tapped')) as adb:
            with self.assertRaises(ValueError):
                office.app_ui({}, 'com.onlyoffice.documents')
            with self.assertRaises(ValueError):
                office.tap({'android': {'packageName': 'com.onlyoffice.documents'}}, '^Home$')
            adb.assert_not_called()

    def test_office_handoff_refuses_foreign_chooser_and_unbound_second_app(self):
        with patch.object(office, 'ui', return_value=[ET.Element('node', {
                'package': 'com.foreign.app', 'text': 'ONLYOFFICE Documents'})]), \
             patch.object(office._device, 'tap', side_effect=ValueError('no Seafile open-with')), \
             patch.object(office, 'adb', side_effect=AssertionError('foreign chooser tapped')) as adb:
            with self.assertRaises(ValueError):
                office.choose_office_from_seafile({})
            adb.assert_not_called()
        catalog = json.loads((Path(__file__).resolve().parent.parent / 'cases/android-apps.json').read_text())
        seafile = next(app for app in catalog['apps'] if 'seafile' in app['serviceIds'])
        invocation = {'invocationId': 'original', 'binding': {'generationId': 'q-0123456789ab'}}
        context = {'seafileInstalledClientReceiptFile':
            '/mnt/media/p0-v3/qualified-cases/original/owner-proofs/seafile-installed-client.json',
            'caSha256': 'a' * 64, 'android': {'api': 34, 'serial': 'emulator-5554'}}
        guest = {'invocationId': 'original', 'containerId': 'b' * 64, 'ownerBridgeSha256': 'c' * 64}
        receipt = {'schemaVersion': 1, 'invocationId': 'original', 'generationId': 'q-0123456789ab',
            'api': 34, 'serial': 'emulator-5554', 'packageName': 'com.seafile.seadroid2',
            'apkSha256': seafile['sha256'], 'signerSha256': seafile['signerSha256'],
            'guestCaAdoptionSha256': 'd' * 64}
        def wire(g=guest, r=receipt):
            return {'/case/qualification-guest-gate.json': json.dumps(g).encode(),
                '/case/qualification-guest-trust-gate.json': json.dumps({
                    'invocationId': 'original', 'generationId': 'q-0123456789ab',
                    'caSha256': 'a' * 64, 'ownerBridgeSha256': g['ownerBridgeSha256'],
                    'ownerAdoptionSha256': 'd' * 64,
                    'seafileInstalledClientReceiptSha256': office._a08.sha(json.dumps(receipt).encode())
                }).encode(),
                '/case/owner-proofs/seafile-installed-client.json': json.dumps(r).encode()}
        def check(files, scope=context):
            with patch.object(office._a08, 'private', side_effect=lambda path, *_: files[str(path)]), \
                 patch.object(office, 'adb', side_effect=AssertionError('ADB before C1 gate')) as adb:
                office.seafile_handoff_admission(scope, invocation, '/case')
                adb.assert_not_called()
        check(wire())  # Synthetic owner-shaped bytes exercise binding, never attest a real install.
        for variant in (lambda f: f.pop('/case/qualification-guest-trust-gate.json'),
                        lambda f: f.__setitem__('/case/owner-proofs/seafile-installed-client.json', b'{}'),
                        lambda f: f.__setitem__('/case/qualification-guest-gate.json',
                            json.dumps(guest | {'ownerBridgeSha256': 'e' * 64}).encode()),
                        lambda f: f.__setitem__('/case/qualification-guest-trust-gate.json',
                            json.dumps(json.loads(f['/case/qualification-guest-trust-gate.json']) |
                                {'caSha256': 'e' * 64}).encode()),
                        lambda f: f.__setitem__('/case/qualification-guest-trust-gate.json',
                            json.dumps(json.loads(f['/case/qualification-guest-trust-gate.json']) |
                                {'ownerAdoptionSha256': 'e' * 64}).encode())):
            fileset = wire(); variant(fileset)
            with self.subTest(files=fileset.keys()), self.assertRaises((ValueError, KeyError)):
                check(fileset)
        with self.assertRaises(ValueError):
            check(wire(), context | {'seafileInstalledClientReceiptSha256': 'f' * 64})

    def test_office_android_restore_requires_import_proof_before_adb(self):
        oracle = {'documentId': 'a' * 8 + '-aaaa-aaaa-aaaa-' + 'a' * 12 + ':/p0v3-' + 'b' * 32 + '.docx',
                  'seafileRepositoryId': 'a' * 8 + '-aaaa-aaaa-aaaa-' + 'a' * 12,
                  'documentName': 'p0v3-' + 'b' * 32 + '.docx', 'documentSha256': 'c' * 64,
                  'owner': 'owner@localhost.invalid', 'editor': 'reader@localhost.invalid',
                  'deniedUser': 'outsider@localhost.invalid',
                  'ownerMarker': 'Native owner edit ' + 'a' * 24,
                  'editorMarker': 'Native second editor ' + 'b' * 24}
        request = {'schemaVersion': 1, 'invocation': {'serviceId': 'onlyoffice',
            'surface': 'ANDROID', 'variant': 'API34', 'invocationId': 'test',
            'binding': {'phase': 'RESTORE', 'generationId': 'target'}},
            'context': {'android': {'api': 34}, 'origin': 'https://office.datamancy.net/'},
            'url': 'https://office.datamancy.net/', 'sourceOracle': oracle}
        with patch.object(office, 'provenance', return_value='com.example.official'), \
             patch.object(office._a08, 'startup', side_effect=ValueError('unheld source')), \
             patch.object(office, 'adb', side_effect=AssertionError('adb before isolation')) as adb:
            with self.assertRaisesRegex(ValueError, 'unheld source'):
                office.execute(request)  # Fixed original Files endpoint needs no invented context key.
            foreign = dict(request, context=dict(request['context'], seafileOrigin='https://foreign.invalid/'))
            with self.assertRaises(ValueError):
                office.execute(foreign)
            adb.assert_not_called()

    def test_office_android_install_rejects_caller_oracle_before_adb(self):
        request = {'schemaVersion': 1, 'invocation': {'serviceId': 'onlyoffice',
            'surface': 'ANDROID', 'variant': 'API36', 'invocationId': 'test',
            'binding': {'phase': 'INSTALL', 'generationId': 'target'}},
            'context': {'android': {'api': 36}, 'origin': 'https://office.datamancy.net/',
                'seafileOrigin': 'https://files.datamancy.net/', 'sourceOfficeOracle': {}},
            'url': 'https://office.datamancy.net/', 'sourceOracle': None}
        with patch.object(office, 'provenance', return_value='com.example.official'), \
             patch.object(office, 'adb', side_effect=AssertionError('adb before source')) as adb:
            with self.assertRaises(ValueError):
                office.execute(request)
            adb.assert_not_called()


if __name__ == '__main__':
    unittest.main()

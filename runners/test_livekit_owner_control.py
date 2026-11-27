#!/usr/bin/env python3
"""Pure CASE_PREPARE room-proof and source-closure negatives; no issuer or SFU calls."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
NATIVE = ROOT / 'livekit-native.py'


def load_native():
    spec = importlib.util.spec_from_file_location('livekit_native_owner_proof', NATIVE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LiveKitOwnerControlTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = load_native()
        cls.candidate = {field: 'a' * 64 for field in (
            'implementationSha256', 'artifactsSha256', 'configurationSha256',
            'acceptanceSha256', 'sitePolicySha256')}
        cls.candidate.update(qualificationScope='LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE',
                             temporaryCredentialPolicy='AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED',
                             independentOffsiteCustodyVerified=False,
                             offsiteCustodyStatus='DEFERRED_UNVERIFIED')

    def fixture(self, directory, phase='INSTALL'):
        proofs = directory / 'owner-proofs'
        proofs.mkdir(mode=0o700)
        invocation = 'case-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
        source = {'sourceGenerationId': 'q-aaaaaaaaaaaa',
                  'roomId': '!abcdefgh:matrix.datamancy.net'}
        generation = source['sourceGenerationId'] if phase == 'INSTALL' else 'q-bbbbbbbbbbbb'
        call = {'binding': {'phase': phase, 'generationId': generation,
                            'candidate': self.candidate}, 'invocationId': invocation}
        intent = proofs / 'livekit-room-prepare.intent.json'
        intent.write_bytes(json.dumps({'schemaVersion': 1, 'action': 'PREPARE_ORIGINAL_ROOM',
            'invocationId': invocation, 'phase': phase, 'sourceGenerationId': source['sourceGenerationId'],
            'targetGenerationId': generation, 'roomId': source['roomId'],
            'selectedManifestSha256': 'c' * 64}, separators=(',', ':')).encode())
        intent.chmod(0o600)
        result = proofs / 'livekit-room.result.json'
        value = {'schemaVersion': 1, 'invocationId': invocation, 'phase': phase,
                 'sourceGenerationId': source['sourceGenerationId'], 'targetGenerationId': generation,
                 'sourceBundleSha256': 'b' * 64,
                 'releaseCandidateSha256': self.native.full9_sha(self.candidate),
                 'selectedManifestSha256': 'c' * 64, 'roomId': source['roomId'],
                 'selectedLivekitContainerId': 'd' * 64,
                 'ownerOriginalReceiptSha256': 'e' * 64,
                 'readerOriginalReceiptSha256': 'f' * 64,
                 'invalidTokenDenied': True, 'nativeRoomReadback': True,
                 'ownerEffectFenced': True, 'roomCreated': False}
        native = proofs / 'livekit-room.intent.json'
        native_fields = {key: value[key] for key in (
            'schemaVersion', 'invocationId', 'phase', 'sourceGenerationId',
            'targetGenerationId', 'sourceBundleSha256', 'releaseCandidateSha256',
            'selectedManifestSha256', 'roomId', 'selectedLivekitContainerId',
            'ownerOriginalReceiptSha256', 'readerOriginalReceiptSha256')}
        native_fields['localPrepareIntentSha256'] = hashlib.sha256(intent.read_bytes()).hexdigest()
        native.write_bytes(json.dumps(native_fields, separators=(',', ':')).encode())
        native.chmod(0o600)
        value['ownerIntentSha256'] = hashlib.sha256(native.read_bytes()).hexdigest()
        raw = json.dumps(value, separators=(',', ':')).encode()
        result.write_bytes(raw)
        result.chmod(0o600)
        context = {'originalRtcRoomProofFile': str(result),
                   'originalRtcRoomProofSha256': hashlib.sha256(raw).hexdigest(),
                   'bundleSha256': 'b' * 64,
                   'sourceBundleSha256': 'b' * 64}
        return context, call, source, value, result

    def checked(self, context, directory, call, source):
        def private_file(path, limit):
            self.assertEqual(path.parent, directory / 'owner-proofs')
            self.assertLessEqual(path.stat().st_size, limit)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            return path
        return self.native.original_room_proof(context, directory, call, source,
                                              'c' * 64, 'd' * 64, private_file)

    def test_exact_owner_result_and_restored_source_binding(self):
        for phase in ('INSTALL', 'RESTORE'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp).resolve()
                context, call, source, expected, _ = self.fixture(directory, phase)
                self.assertEqual(self.checked(context, directory, call, source), expected)

    def test_full9_and_participant_denial_are_not_admin_grants(self):
        altered = dict(self.candidate, independentOffsiteCustodyVerified=True)
        with self.assertRaises(ValueError):
            self.native.full9_sha(altered)
        with self.assertRaises(ValueError):
            self.native.full9_sha({k: v for k, v in self.candidate.items()
                                   if k != 'sitePolicySha256'})
        token = 'header.payload.signature123'
        self.assertEqual(self.native.invalid_participant(token).split('.')[:2], ['header', 'payload'])
        self.assertNotEqual(self.native.invalid_participant(token), token)

    def test_unknown_native_ack_or_changed_intent_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp).resolve()
            context, call, source, _, result = self.fixture(directory)
            result.unlink()  # Native effect intent exists but has no acknowledged result.
            with self.assertRaises((FileNotFoundError, ValueError)):
                self.checked(context, directory, call, source)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp).resolve()
            context, call, source, _, _ = self.fixture(directory)
            native_intent = directory / 'owner-proofs/livekit-room.intent.json'
            native_intent.write_bytes(native_intent.read_bytes() + b' ')
            with self.assertRaises(ValueError):
                self.checked(context, directory, call, source)

    def test_foreign_or_partial_owner_result_refused(self):
        for field, changed in (('ownerEffectFenced', False), ('nativeRoomReadback', False),
                               ('roomId', '!foreignroom:matrix.datamancy.net'),
                               ('selectedManifestSha256', '0' * 64),
                               ('sourceBundleSha256', '0' * 64),
                               ('releaseCandidateSha256', '0' * 64),
                               ('ownerIntentSha256', '0' * 64),
                               ('readerOriginalReceiptSha256', 'e' * 64)):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp).resolve()
                context, call, source, value, result = self.fixture(directory)
                value[field] = changed
                raw = json.dumps(value, separators=(',', ':')).encode()
                result.write_bytes(raw)
                context['originalRtcRoomProofSha256'] = hashlib.sha256(raw).hexdigest()
                with self.assertRaises(ValueError):
                    self.checked(context, directory, call, source)
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp).resolve()
            context, call, source, _, _ = self.fixture(directory)
            context['originalRtcRoomProofFile'] = str(directory / 'outside-room.result.json')
            with self.assertRaises(ValueError):
                self.checked(context, directory, call, source)

    def test_no_client_admin_transport_and_browser_pin(self):
        source = NATIVE.read_text()
        for forbidden in ('/twirp/livekit.RoomService/', 'local-livekit',
                          'p0v3-scoped-room-admin', 'rtcRoomIntentLedgerDirectory',
                          'persist_room_intent(', 'def svc(', 'def jwt('):
            self.assertNotIn(forbidden, source)
        self.assertIn("'/livekit/jwt/sfu/get?room='", source)
        self.assertIn('ownerMatrixBearerFile', source)
        self.assertIn('readerMatrixBearerFile', source)
        browser = (ROOT / 'livekit-browser.py').read_text()
        self.assertIn(hashlib.sha256(NATIVE.read_bytes()).hexdigest(), browser)


if __name__ == '__main__':
    unittest.main()

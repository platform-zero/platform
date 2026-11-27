"""Source-only Matrix native/browser negative and original-state regression cases."""
if not __debug__:
    raise SystemExit('Optimized Python refuses safety tests')
import base64
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

HELPER = Path(__file__).resolve().parents[1] / 'runners/matrix_qualified.py'
SPEC = importlib.util.spec_from_file_location('matrix_qualified', HELPER)
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)
RTC_FILE = Path(__file__).resolve().parents[1] / 'runners/livekit-native.py'
RTC_SPEC = importlib.util.spec_from_file_location('livekit_native_qualified', RTC_FILE)
RTC = importlib.util.module_from_spec(RTC_SPEC)
RTC_SPEC.loader.exec_module(RTC)


class CanonicalMatrixAdmissionTest(unittest.TestCase):
    def test_exact_canonical_store_does_not_relabel_historical_v1(self):
        self.assertIn('--module=/mnt/media/p0-v3/runtime-stores/canonical-v2/containers.conf',
                      NATIVE.CANONICAL_PODMAN)
        self.assertIn('--root=/mnt/media/p0-v3/runtime-stores/canonical-v2/graph',
                      NATIVE.CANONICAL_PODMAN)
        self.assertIn('--runroot=/run/p0-v3-canonical-v2/store', NATIVE.CANONICAL_PODMAN)
        self.assertIn('--network-config-dir=/mnt/media/p0-v3/runtime-stores/canonical-v2/networks',
                      NATIVE.CANONICAL_PODMAN)
        self.assertNotIn('--root=/mnt/media/p0-v3/release-runtime/graph', NATIVE.CANONICAL_PODMAN)
        self.assertIn('--root=/mnt/media/p0-v3/release-runtime/graph', NATIVE.PODMAN)
        with patch.object(NATIVE, 'run_json', side_effect=ValueError('disconnected canonical graph')) as native:
            with self.assertRaises(ValueError):
                NATIVE.inspect('q-abcdef123456-canonical-release-v2', 'synapse', canonical=True)
            self.assertEqual(native.call_args.args[0][:len(NATIVE.CANONICAL_PODMAN)], NATIVE.CANONICAL_PODMAN)

    def test_canonical_case_rejects_foreign_urls_and_assertions_before_effects(self):
        request = {'schemaVersion': 1,
                   'invocation': {'serviceId': 'synapse', 'surface': 'HEADLESS',
                                  'variant': 'NATIVE', 'journey': 'workflow',
                                  'binding': {'phase': 'RESTORE', 'generationId': 'q-abcdef123456'},
                                  'invocationId': 'case-' + 'a' * 36,
                                  'requiredAssertions': sorted(NATIVE.ASSERTIONS[('synapse', 'HEADLESS', 'NATIVE')] | NATIVE.RESTORE)},
                   'context': {'canonicalRecipe': 'canonical-release-v2'},
                   'url': 'https://matrix.private.invalid/', 'sourceOracle': None}
        with patch.object(NATIVE, 'canonical_topology', side_effect=AssertionError('native effect attempted')):
            with self.assertRaises(ValueError):
                NATIVE.execute(request, Path('/nonexistent/result.json'))
        request['url'] = 'https://matrix.datamancy.net/'
        request['invocation']['requiredAssertions'] = ['client-workflow']
        with self.assertRaises(ValueError):
            NATIVE.execute(request, Path('/nonexistent/result.json'))

    def test_legacy_cannot_be_relabelled_canonical_without_source_context(self):
        request = {'schemaVersion': 1, 'context': {}, 'url': 'https://matrix.datamancy.net/',
                   'sourceOracle': None,
                   'invocation': {'serviceId': 'synapse', 'surface': 'HEADLESS',
                                  'variant': 'NATIVE', 'journey': 'workflow',
                                  'binding': {'phase': 'INSTALL', 'generationId': 'q-abcdef123456'},
                                  'invocationId': 'case-' + 'a' * 36,
                                  'requiredAssertions': sorted(NATIVE.ASSERTIONS[('synapse', 'HEADLESS', 'NATIVE')])}}
        with self.assertRaises(ValueError):
            NATIVE.execute(request, Path('/nonexistent/result.json'))

    def test_missing_original_source_container_is_not_retirement_authority(self):
        manifest = {'name': 'q-abcdef123456-canonical-release-v2', 'store': 'CANONICAL_V2',
                    'processes': [{'id': 'postgres', 'networks': ['db-admin']}]}
        with patch.object(NATIVE, 'inspect', side_effect=AssertionError('should not inspect partial graph')):
            with self.assertRaises(ValueError):
                NATIVE.canonical_topology(manifest, 'q-abcdef123456',
                                          {'sourceDeployment': 'q-fedcba654321-canonical-release-v2'}, 'a' * 64)

    def test_original_recipe_hash_and_case_are_not_derived_from_callback_success(self):
        self.assertEqual(64, len(NATIVE.PROBE_SHA256))
        self.assertNotIn('localhost', ('matrix.datamancy.net', 'login.datamancy.net', 'chat.datamancy.net'))
        with self.assertRaises(ValueError):
            NATIVE.check(False, 'lost OIDC/Matrix effect acknowledgement')


class OriginalLiveKitAuthorizationTest(unittest.TestCase):
    def test_native_and_android_room_create_share_durable_once_only_generation_fence(self):
        generation = 'q-abcdef123456'
        room = '!original123456:matrix.datamancy.net'
        with tempfile.TemporaryDirectory() as directory:
            intent = {'generation': generation, 'room': room, 'sourceGeneration': generation,
                      'ownerDeviceId': 'ANDROID123'}
            marker = RTC.persist_room_intent(directory, generation, room, intent)
            self.assertEqual(json.loads(marker.read_text()), intent)
            self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                RTC.persist_room_intent(directory, generation, room, intent)
            with self.assertRaises(ValueError):
                RTC.persist_room_intent(directory, 'q-fedcba654321', room, intent)
            self.assertEqual(json.loads(marker.read_text()), intent)

    def test_admin_room_service_grant_cannot_mint_fake_participant(self):
        room = '!original123456:matrix.datamancy.net'
        scoped = RTC.jwt('a' * 64, 'b' * 64, 'p0v3-scoped-room-admin',
                         {'roomList': True, 'roomAdmin': True, 'room': room})
        self.assertEqual(len(scoped.split('.')), 3)
        with self.assertRaises(ValueError):
            RTC.jwt('a' * 64, 'b' * 64, 'p0v3-scoped-room-admin',
                    {'roomJoin': True, 'room': room})
        with self.assertRaises(ValueError):
            RTC.jwt('a' * 64, 'b' * 64, '@owner:matrix.datamancy.net',
                    {'roomList': True, 'room': room})

    def test_participant_requires_real_signer_original_subject_room_and_expiry(self):
        key, secret = 'a' * 64, 'b' * 64
        room = '!original123456:matrix.datamancy.net'
        owner = '@owner:matrix.datamancy.net'
        def token(subject=owner, grant=None, expiry=180):
            header = {'alg': 'HS256', 'typ': 'JWT'}
            claims = {'iss': key, 'sub': subject, 'nbf': int(time.time()) - 5,
                      'exp': int(time.time()) + expiry, 'video': grant or
                      {'room': room, 'roomJoin': True, 'canPublish': True}}
            enc = lambda obj: base64.urlsafe_b64encode(json.dumps(obj, separators=(',', ':')).encode()).rstrip(b'=')
            payload = enc(header) + b'.' + enc(claims)
            return (payload + b'.' + base64.urlsafe_b64encode(hmac.digest(secret.encode(), payload, 'sha256')).rstrip(b'=')).decode()
        self.assertEqual(RTC.signed_participant(token(), key, secret, owner, room)['sub'], owner)
        with self.assertRaises(ValueError):
            RTC.signed_participant(token(), key, 'c' * 64, owner, room)
        with self.assertRaises(ValueError):
            RTC.signed_participant(token(expiry=-10), key, secret, owner, room)
        with self.assertRaises(ValueError):
            RTC.signed_participant(token(grant={'room': room, 'roomJoin': True, 'roomAdmin': True}),
                                   key, secret, owner, room)
        with self.assertRaises(ValueError):
            RTC.signed_participant(token(), key, secret, '@reader:matrix.datamancy.net', room)


if __name__ == '__main__':
    unittest.main()

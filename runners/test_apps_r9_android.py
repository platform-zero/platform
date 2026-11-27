#!/usr/bin/python3
"""Pure Android QClient/owner-spool consumer contract tests; no ADB or native effects."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

RUNNERS = Path(__file__).resolve().parent
sys.path.insert(0, str(RUNNERS))
spec = importlib.util.spec_from_file_location('matrix_android_qualified', RUNNERS / 'matrix_android_qualified.py')
android = importlib.util.module_from_spec(spec)
spec.loader.exec_module(android)


class Owner:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def call(self, family, payload):
        self.calls.append((family, payload))
        return self.result


class AndroidOwnerBoundaryTest(unittest.TestCase):
    def setUp(self):
        self.generation = 'q-abcdef012345'
        self.context = {'targetGeneration': self.generation, 'targetPhase': 'RESTORE',
            'invocationId': 'case-00000000-0000-4000-8000-000000000000',
            'manifest': {'path': '/protected/manifest.json', 'sha256': 'a' * 64,
                         'runtimeFingerprint': 'b' * 64}}
        self.base = {'generationId': self.generation, 'phase': 'RESTORE',
            'invocationId': self.context['invocationId'],
            'manifestSha256': 'a' * 64, 'runtimeFingerprint': 'b' * 64}

    def test_owner_request_is_fixed_and_bound_to_exact_target(self):
        owner = Owner(dict(self.base, subjects={'owner': {}, 'reader': {}}))
        answer = android.owner_readback(owner, self.context, 'READ_MAS_LINKS')
        self.assertEqual(answer['generationId'], self.generation)
        self.assertEqual(owner.calls, [('MATRIX', {'action': 'READ_MAS_LINKS'})])
        with self.assertRaises(ValueError):
            android.owner_readback(owner, self.context, 'ARBITRARY_EXEC', command='podman')
        owner.result = dict(owner.result, manifestSha256='c' * 64)
        with self.assertRaises(ValueError):
            android.owner_readback(owner, self.context, 'READ_MAS_LINKS')

    def test_original_pkce_session_requires_completed_same_phase_receipt_and_native_whoami(self):
        source = {'sourceGenerationId': 'q-111111111111', 'sourceRecipeSha256': 'f' * 64,
                  'matrixUserId': '@owner:matrix.datamancy.net',
                  'masSubject': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'}
        context = dict(self.context, freshOriginalSessionFile='/protected/session.token',
                       freshOriginalSessionReceiptFile='/protected/session-receipt.json',
                       nativeMatrixBridge={})
        token = b'A' * 64  # Pure fixture bytes; not an issuer credential.
        receipt = {'schemaVersion': 1, 'phase': 'RESTORE',
                   'sourceGenerationId': source['sourceGenerationId'],
                   'targetGenerationId': self.generation, 'selectedManifestSha256': 'a' * 64,
                   'sourceRecipeSha256': source['sourceRecipeSha256'],
                   'ownerUserId': source['matrixUserId'], 'ownerMasSubject': source['masSubject'],
                   'registeredClientId': '01J00000000000000000000001',
                   'privateTokenSha256': android.sha(token), 'pkceIssuanceSha256': '1' * 64,
                   'elementNativeInvocationId': self.context['invocationId'],
                   'elementNativeResultSha256': '2' * 64}
        pinned = json.dumps(receipt).encode()
        def original(path, *args):
            return token if path == context['freshOriginalSessionFile'] else pinned
        with patch.object(android, 'private', side_effect=original), \
             patch.object(android, 'matrix_get', return_value={'user_id': source['matrixUserId']}) as query:
            self.assertEqual(android.admitted_original_session(context, source, 'RESTORE'), receipt)
            self.assertEqual(query.call_count, 1)
        receipt['privateTokenSha256'] = '0' * 64
        pinned = json.dumps(receipt).encode()
        with patch.object(android, 'private', side_effect=original), \
             patch.object(android, 'matrix_get', side_effect=AssertionError('Wrong token must not reach issuer')):
            with self.assertRaises(ValueError):
                android.admitted_original_session(context, source, 'RESTORE')
        receipt['privateTokenSha256'] = android.sha(token)
        receipt['phase'] = 'INSTALL'
        pinned = json.dumps(receipt).encode()
        with patch.object(android, 'private', side_effect=original):
            with self.assertRaises(ValueError):
                android.admitted_original_session(context, source, 'RESTORE')

    def test_owner_refresh_rebinds_only_acked_versioned_same_original_bytes(self):
        source = {'sourceGenerationId': 'q-111111111111', 'sourceRecipeSha256': 'f' * 64,
                  'matrixUserId': '@owner:matrix.datamancy.net',
                  'masSubject': 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'}
        root = Path('/case')
        current = root / 'owner-proofs' / 'matrix-original-owner-session.token'
        prior = root / 'owner-proofs' / 'matrix-original-owner-session.json'
        new = root / 'owner-proofs' / 'matrix-original-owner-session-2.token'
        next_file = root / 'owner-proofs' / 'matrix-original-owner-session-2.json'
        old_bytes = b'A' * 64
        new_bytes = b'B' * 64
        receipt = {'schemaVersion': 1, 'phase': 'RESTORE',
                   'sourceGenerationId': source['sourceGenerationId'],
                   'targetGenerationId': self.generation, 'selectedManifestSha256': 'a' * 64,
                   'sourceRecipeSha256': source['sourceRecipeSha256'],
                   'ownerUserId': source['matrixUserId'], 'ownerMasSubject': source['masSubject'],
                   'registeredClientId': '01J00000000000000000000001',
                   'privateTokenSha256': android.sha(old_bytes), 'pkceIssuanceSha256': '1' * 64,
                   'elementNativeInvocationId': self.context['invocationId'],
                   'elementNativeResultSha256': '2' * 64}
        renewed = dict(receipt, privateTokenSha256=android.sha(new_bytes))
        prior_bytes, next_bytes = json.dumps(receipt).encode(), json.dumps(renewed).encode()
        context = dict(self.context, freshOriginalSessionFile=str(current),
                       freshOriginalSessionReceiptFile=str(prior))
        def read(path, *args):
            return {str(current): old_bytes, str(prior): prior_bytes,
                    str(new): new_bytes, str(next_file): next_bytes}[str(path)]
        answer = dict(self.base, sequence=2, priorSessionReceiptSha256=android.sha(prior_bytes),
                      sessionReceiptSha256=android.sha(next_bytes), sessionTokenSha256=android.sha(new_bytes))
        with patch.object(android, 'private', side_effect=read), \
             patch.object(android, 'owner_readback', return_value=answer) as call, \
             patch.object(android, 'admitted_original_session', side_effect=[receipt, renewed]):
            android.refresh_original_session(context, source, 'RESTORE', object(), root, 2)
        self.assertEqual(context['freshOriginalSessionFile'], str(new))
        self.assertEqual(context['freshOriginalSessionReceiptFile'], str(next_file))
        self.assertEqual(call.call_args.args[2], 'REFRESH_OWNER_SESSION')
        self.assertEqual(call.call_args.kwargs, {'priorSessionReceiptSha256': android.sha(prior_bytes)})
        context['freshOriginalSessionFile'] = str(current)
        context['freshOriginalSessionReceiptFile'] = str(prior)
        with patch.object(android, 'private', side_effect=read), \
             patch.object(android, 'owner_readback', return_value=dict(answer, sessionTokenSha256='0' * 64)), \
             patch.object(android, 'admitted_original_session', return_value=receipt):
            with self.assertRaises(ValueError):
                android.refresh_original_session(context, source, 'RESTORE', object(), root, 2)
        self.assertEqual(context['freshOriginalSessionFile'], str(current))

    def test_prelogin_baseline_is_owner_issued_without_device_hint(self):
        original = {'matrixUserId': '@owner:matrix.datamancy.net',
                    'sourceGenerationId': 'q-111111111111', 'sourceRecipeSha256': 'f' * 64}
        owner = Owner(dict(self.base, ownerUserId=original['matrixUserId'],
                           sourceGenerationId=original['sourceGenerationId'],
                           sourceRecipeSha256=original['sourceRecipeSha256'],
                           baselineSha256='0' * 64, deviceCount=2))
        self.assertEqual(android.device_baseline(self.context, original, owner), '0' * 64)
        self.assertEqual(owner.calls, [('MATRIX', {'action': 'DEVICE_BASELINE'})])
        owner.result = dict(owner.result, ownerUserId='@reader:matrix.datamancy.net')
        with self.assertRaises(ValueError):
            android.device_baseline(self.context, original, owner)

    def test_postlogin_owner_observation_rejects_ui_id_spoof_and_unbound_bytes(self):
        receipt = {'deviceId': 'ACTUALDEVICE1', 'baselineSha256': '0' * 64,
                   'ownerUserId': '@owner:matrix.datamancy.net',
                   'nativeDeviceSource': 'SYNAPSE_AUTHENTICATED_NEW_DEVICE'}
        raw = json.dumps(receipt).encode()
        result = dict(self.base, nativeObservationSha256=android.sha(raw),
                      baselineSha256='0' * 64, ownerUserId=receipt['ownerUserId'],
                      deviceId=receipt['deviceId'])
        owner = Owner(result)
        original = {'matrixUserId': receipt['ownerUserId']}
        context = dict(self.context, nativeObservationFile='/protected/postlogin-owner.json')
        with patch.object(android, 'private', return_value=raw), \
             patch.object(android, 'matrix_get', side_effect=AssertionError('No issuer call after mismatch')):
            with self.assertRaises(ValueError):
                android.native_oracle(context, original, 'RESTORE', owner, '0' * 64, 'IMPOSTOR123')
        self.assertEqual(owner.calls, [('MATRIX', {'action': 'READ_ANDROID_DEVICE',
                                                   'baselineSha256': '0' * 64})])
        owner.result = dict(result, nativeObservationSha256='f' * 64)
        with patch.object(android, 'private', return_value=raw):
            with self.assertRaises(ValueError):
                android.native_oracle(context, original, 'RESTORE', owner, '0' * 64, 'ACTUALDEVICE1')

    def test_postlogin_observation_reads_same_original_event_media_and_mas_link(self):
        owner_id = '@owner:matrix.datamancy.net'
        mas_owner, mas_reader = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
        original = {'matrixUserId': owner_id, 'sourceStore': 'CANONICAL_V2',
                    'masSubject': mas_owner, 'masReaderSubject': mas_reader,
                    'roomId': '!original:matrix.datamancy.net', 'eventId': '$originalevent',
                    'cipherSha256': android.sha(b'encrypted'), 'algorithm': 'm.megolm.v1.aes-sha2',
                    'sessionId': 'ORIGINALSESSION', 'forbiddenRoomId': '!denied:matrix.datamancy.net',
                    'forbiddenEventId': '$deniedevent',
                    'mediaUri': 'mxc://matrix.datamancy.net/ORIGINALMEDIA',
                    'mediaSha256': android.sha(b'original attachment')}
        receipt = {'phase': 'INSTALL', 'generationId': self.generation, 'matrixUserId': owner_id,
                   'roomId': original['roomId'], 'eventId': original['eventId'],
                   'cipherSha256': original['cipherSha256'], 'masSubject': mas_owner,
                   'deniedRoomId': original['forbiddenRoomId'], 'deniedStatus': 403,
                   'deviceId': 'ACTUALDEVICE1', 'baselineSha256': '0' * 64,
                   'ownerUserId': owner_id, 'nativeDeviceSource': 'SYNAPSE_AUTHENTICATED_NEW_DEVICE'}
        raw = json.dumps(receipt).encode()
        context = dict(self.context, targetPhase='INSTALL', nativeObservationFile='/protected/postlogin.json',
                       freshOriginalSessionFile='/protected/original-session')
        first = dict(self.base, phase='INSTALL', nativeObservationSha256=android.sha(raw),
                     baselineSha256='0' * 64, ownerUserId=owner_id, deviceId='ACTUALDEVICE1')
        links = dict(self.base, phase='INSTALL', containerId='1' * 64,
                     subjects={'owner': {'nativeSubject': mas_owner, 'upstreamSubject': '11111111-1111-4111-8111-111111111111'},
                               'reader': {'nativeSubject': mas_reader, 'upstreamSubject': '22222222-2222-4222-8222-222222222222'}})
        calls = []
        def readback(_control, _context, action, **fields):
            calls.append((action, fields))
            return first if action == 'READ_ANDROID_DEVICE' else links
        def native_get(_context, path, token, expected=200, parse_json=True):
            if path.endswith('/whoami'): return {'user_id': owner_id}
            if path.endswith('/event/%24deniedevent'):
                self.assertEqual(expected, 403)
                return {'errcode': 'M_FORBIDDEN'}
            if '/event/' in path:
                return {'event_id': original['eventId'], 'room_id': original['roomId'],
                        'sender': owner_id, 'type': 'm.room.encrypted',
                        'content': {'algorithm': original['algorithm'], 'session_id': original['sessionId'],
                                    'ciphertext': 'encrypted'}}
            if '/media/download/' in path:
                return b'' if expected == 401 else b'original attachment'
            raise AssertionError('Unexpected native Matrix request ' + path)
        def private_bytes(path, *args):
            return raw if path == context['nativeObservationFile'] else b'A' * 40
        with patch.object(android, 'owner_readback', side_effect=readback), \
             patch.object(android, 'private', side_effect=private_bytes), \
             patch.object(android, 'matrix_get', side_effect=native_get), \
             patch.object(android, 'selected_target', return_value={'containerId': '1' * 64}):
            self.assertEqual(android.native_oracle(context, original, 'INSTALL', object(),
                                                  '0' * 64, 'ACTUALDEVICE1'), receipt)
        self.assertEqual(calls, [('READ_ANDROID_DEVICE', {'baselineSha256': '0' * 64}),
                                 ('READ_MAS_LINKS', {})])

    def test_android_order_is_baseline_login_issuer_then_original_room(self):
        code = (RUNNERS / 'matrix_android_qualified.py').read_text().split('def execute(request):', 1)[1]
        markers = ('refresh_original_session(context, source, phase, control, root, 2)',
                   'baseline_sha = device_baseline(', 'login(android, source, custody, phase)',
                   'ui_device_id = actual_android_device(', 'observed = native_oracle(',
                   'original_room(android, source, phase)',
                   'refresh_original_session(context, source, phase, control, root, 3)',
                   'prepare_android_rtc_room(',
                   'refresh_original_session(context, source, phase, control, root, 4)')
        positions = [code.index(marker) for marker in markers]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("ui_device_id=", code[positions[0]:positions[3]])
        self.assertIn('need(native_oracle(context, source, phase, control, baseline_sha, ui_device_id) == observed',
                      code[positions[-1]:])
        self.assertIn("'REFRESH_OWNER_SESSION'", (RUNNERS / 'matrix_android_qualified.py').read_text())

    def test_original_cids_require_independent_owner_stop_readback(self):
        source = {'sourceGenerationId': 'q-111111111111', 'sourceDeployment': 'q-111111111111-v2',
                  'sourceRecipeSha256': 'd' * 64, 'sourceContainers': {'synapse': 'e' * 64}}
        isolation = {'sourceStoppedProofSha256': 'f' * 64}
        result = dict(self.base, **source, sourceStoppedProofSha256='f' * 64,
                      stoppedContainers={'synapse': {'id': 'e' * 64, 'running': False, 'pid': 0}})
        owner = Owner(result)
        self.assertIs(android.stopped_source(owner, self.context, source, isolation), result)
        self.assertEqual(owner.calls[0][1], {'action': 'READ_SOURCE_STOPPED'})
        owner.result = dict(result, stoppedContainers={'synapse': {'id': 'e' * 64, 'running': True, 'pid': 22}})
        with self.assertRaises(ValueError):
            android.stopped_source(owner, self.context, source, isolation)

    def test_selected_target_checks_manifest_image_and_exact_network(self):
        manifest = {'processes': [{'id': 'livekit', 'imageId': '0' * 64,
                                   'networks': ['rtc-data', 'qualification-web']}]}
        name = self.generation + '-v2'
        networks = {'p0v3-live-' + name + '-' + net: ip for net, ip in
                    [('rtc-data', '10.24.1.4'), ('qualification-web', '10.24.2.5')]}
        target = dict(self.base, process='livekit', deployment=name, containerId='1' * 64,
                      imageId='0' * 64, running=True, networks=networks)
        owner = Owner(target)
        with patch.object(android, 'private', return_value=json.dumps(manifest).encode()), \
             patch.object(android, 'selected_r9_member', return_value=name):
            self.assertIs(android.selected_target(owner, self.context, 'livekit'), target)
            owner.result = dict(target, imageId='2' * 64)
            with self.assertRaises(ValueError):
                android.selected_target(owner, self.context, 'livekit')
            owner.result = dict(target, networks={'p0v3-live-' + name + '-rtc-data': '10.24.1.4'})
            with self.assertRaises(ValueError):
                android.selected_target(owner, self.context, 'livekit')

    def test_turn_capture_uses_owner_before_and_after_ui_not_host_nsenter(self):
        target_id = '1' * 64
        policy = {'generationId': self.generation, 'role': 'owner',
                  'androidBridgeAddress': '10.24.1.8', 'turnAddress': '10.24.1.5',
                  'sfuAddress': '10.24.2.5', 'caddyClientIp': '10.24.1.4',
                  'livekitContainerId': target_id}
        guest = type('Guest', (), {'policy': policy, 'android': {},
                                    'intent': Path('/protected/guest-intent.json')})()
        receipt = {'generationId': self.generation, 'deviceId': 'DEVICE123', 'phase': 'RESTORE'}
        source = {'roomId': '!original:matrix.datamancy.net',
                  'matrixUserId': '@owner:matrix.datamancy.net'}
        start = dict(self.base, captureId='e' * 64, containerId=target_id, started=True)
        media = {'captureId': 'e' * 64, 'clientAddress': '10.24.1.8',
                 'turnAddress': '10.24.1.5', 'sfuAddress': '10.24.2.5',
                 'nominatedPairDigest': 'd' * 64, 'iceLocalCandidateType': 'relay',
                 'iceBytesSent': 2048, 'iceBytesReceived': 4096,
                 'turnSocketObservationSha256': 'c' * 64}
        stop = dict(self.base, captureId='e' * 64, containerId=target_id, stopped=True,
                    kernelPacketsDropped=0, truncated=False, pcapSha256='b' * 64, media=media)
        class Scripted(Owner):
            def __init__(self):
                super().__init__(start)
                self.results = [start, stop]
            def call(self, family, payload):
                self.result = self.results.pop(0)
                return super().call(family, payload)
        owner = Scripted()
        context = dict(self.context, androidBridgeAddress='10.24.1.8')
        selected = {'containerId': target_id,
                    'networks': {'p0v3-live-' + self.generation + '-v2-qualification-web': '10.24.1.5',
                                 'p0v3-live-' + self.generation + '-v2-rtc-data': '10.24.2.5'}}
        with patch.object(android, 'selected_target', return_value=selected), \
             patch.object(android, 'selected_r9_member', return_value=self.generation + '-v2'), \
             patch.object(android, '_guest_snapshot', side_effect=[[0, 0, 0, 0, 0],
                                                              [1, 0, 1, 1, 1]]), \
             patch.object(android, 'private', return_value=b'guest intent'):
            with android.NativeTurnCapture(context, source, receipt, guest, owner) as capture:
                self.assertEqual(owner.calls[0][1], {'action': 'CAPTURE_BEGIN', 'roomId': source['roomId']})
            report = capture.proof()
        self.assertEqual(owner.calls[1][1], {'action': 'CAPTURE_END', 'captureId': 'e' * 64})
        self.assertEqual(report['turnSocketObservationSha256'], 'c' * 64)
        self.assertEqual(report['listenerHost'], 'matrix-rtc.datamancy.net')

    def test_no_host_privilege_transport_left_in_android_consumer(self):
        text = (RUNNERS / 'matrix_android_qualified.py').read_text()
        for forbidden in ('/usr/bin/sudo', '/usr/bin/podman', '/usr/bin/nsenter',
                          "subprocess.Popen(command", "'/proc/' + str(bridge["):
            self.assertNotIn(forbidden, text)
        self.assertIn("control.call('MATRIX'", text)


if __name__ == '__main__':
    unittest.main()

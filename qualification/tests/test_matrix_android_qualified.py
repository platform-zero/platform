"""Source-only regressions for exact original Element X admission. Never run this implementation phase."""
if not __debug__:
    raise SystemExit('Optimized Python refuses safety tests')
import importlib.util
import ipaddress
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

HELPER = Path(__file__).resolve().parents[1] / 'runners/matrix_android_qualified.py'
SPEC = importlib.util.spec_from_file_location('matrix_android_qualified', HELPER)
ANDROID = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ANDROID)


class AndroidOriginalAdmissionTest(unittest.TestCase):
    def test_selected_android_graph_refuses_old_store_and_foreign_resource_before_effects(self):
        # Android now uses the separately held typed NativeCaseControl, not a
        # caller-supplied host Podman root/module or arbitrary native command.
        source = HELPER.read_text()
        self.assertNotIn('canonical_podman(', source)
        self.assertNotIn('nativePodman', source)
        graph = {'indexSha256': 'a' * 64, 'manifestSha256': 'b' * 64}
        generation = 'q-123456789abc'
        manifest = {'name': generation + '-v2', 'store': 'CANONICAL_V2',
            'fragmentBinding': {'recipe': 'canonical-shared-core-v3', 'phase': 'INSTALL',
                'resources': {'fragments/v3/canonical/r9/index.yaml': graph['indexSha256'],
                              'fragments/v3/canonical/r9/manifest.yaml': graph['manifestSha256'],
                              'fragments/v3/livekit/r1/fragment.yaml': 'c' * 64,
                              'fragments/v3/matrix-authentication-service/r3/fragment.yaml': 'd' * 64}}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'manifest.json'
            def context():
                raw = json.dumps(manifest).encode()
                path.write_bytes(raw); path.chmod(0o600)
                return {'manifest': {'path': str(path), 'sha256': ANDROID.sha(raw)},
                        'selectedR9Graph': graph}
            self.assertEqual(ANDROID.selected_r9_member(context(), generation, 'INSTALL'), manifest['name'])
            manifest['store'] = 'LEGACY'
            with self.assertRaises(ValueError):
                ANDROID.selected_r9_member(context(), generation, 'INSTALL')
            manifest['store'] = 'CANONICAL_V2'
            del manifest['fragmentBinding']['resources']['fragments/v3/livekit/r1/fragment.yaml']
            with self.assertRaises(ValueError):
                ANDROID.selected_r9_member(context(), generation, 'INSTALL')

    def test_official_binary_and_signer_pins_are_exact_existing_catalog(self):
        catalog = json.loads((Path(__file__).resolve().parents[1] / 'cases/android-apps.json').read_text())
        app = next(app for app in catalog['apps'] if app['packageName'] == ANDROID.APP)
        self.assertEqual(app['sha256'], ANDROID.APK_SHA)
        self.assertEqual(app['signerSha256'], ANDROID.SIGNER_SHA)
        self.assertEqual({'element', 'synapse', 'matrix-authentication-service', 'livekit'},
                         set(app['serviceIds']))
        self.assertEqual(set(ANDROID.ORIGINS), set(app['serviceIds']))
        self.assertEqual({'matrix.datamancy.net', 'chat.datamancy.net', 'matrix-auth.datamancy.net',
                          'auth.datamancy.net', 'matrix-rtc.datamancy.net'}, ANDROID.HOSTS)

    def test_room_intent_survives_lost_ack_and_cannot_be_submitted_twice(self):
        import stat
        source = dict(sourceGenerationId='q-0123456789ab', roomId='!original:matrix.datamancy.net')
        observed = dict(generationId='q-fedcba987654', deviceId='ANDROID123')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            intent = root / 'livekit-android-create.intent.json'
            syncs = []
            real_sync = ANDROID.os.fsync
            def sync(fd):
                real_sync(fd)
                syncs.append(stat.S_IFMT(ANDROID.os.fstat(fd).st_mode))
            def uncertain(_control, _context, action, **params):
                self.assertEqual(action, 'ENSURE_ROOM')
                self.assertEqual(syncs, [stat.S_IFREG, stat.S_IFDIR])
                self.assertEqual(params['intentSha256'], ANDROID.sha(ANDROID.private(intent)))
                self.assertEqual(json.loads(ANDROID.private(intent)), dict(room=source['roomId'],
                    generation=observed['generationId'], sourceGeneration=source['sourceGenerationId'],
                    ownerDeviceId=observed['deviceId']))
                raise TimeoutError('owner acknowledgement absent')
            with patch.object(ANDROID.os, 'fsync', side_effect=sync), \
                 patch.object(ANDROID, 'selected_target', return_value={'containerId': 'a' * 64}), \
                 patch.object(ANDROID, 'owner_readback', side_effect=uncertain) as owner:
                with self.assertRaises(TimeoutError):
                    ANDROID.prepare_android_rtc_room({}, source, observed, root, None)
                with self.assertRaises(FileExistsError):
                    ANDROID.prepare_android_rtc_room({}, source, observed, root, None)
                owner.assert_called_once()
                self.assertEqual(set(root.iterdir()), {intent})

    def test_private_file_requires_only_owner_one_link_and_no_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'original.json'
            target.write_text('{}')
            target.chmod(0o600)
            self.assertEqual(ANDROID.private(target), b'{}')
            target.chmod(0o644)
            with self.assertRaises(ValueError):
                ANDROID.private(target)
            target.chmod(0o600)
            link = Path(directory) / 'alias.json'
            link.symlink_to(target)
            with self.assertRaises((ValueError, OSError)):
                ANDROID.private(link)

    def test_secure_input_disallows_whole_secret_in_argv_and_rejects_punctuation(self):
        with patch.object(ANDROID, 'device', return_value=b'') as action:
            ANDROID.type_secret({'adb': '/usr/bin/adb', 'serial': 'emulator-5554'}, 'aB56C7')
            arguments = action.call_args.args
            self.assertNotIn('aB56C7', str(arguments))
            self.assertEqual(action.call_args.kwargs['input_data'], b'aB56C7\n')
            with self.assertRaises(ValueError):
                ANDROID.type_secret({}, 'abc;rm -rf /')

    def test_android_source_cannot_relabel_configuration_as_selected_relay(self):
        original = {'roomId': '!original123456:matrix.datamancy.net',
                    'matrixUserId': '@owner:matrix.datamancy.net'}
        native = {'generationId': 'q-abcdef123456', 'deviceId': 'DEVICE12345'}
        bare = {'generationId': 'q-abcdef123456', 'phase': 'RESTORE',
                'roomId': original['roomId'], 'matrixUserId': original['matrixUserId'],
                'deviceId': 'DEVICE12345', 'listenerHost': 'rtc.datamancy.net',
                'listenerPort': 3478, 'clientAddress': '10.0.0.4', 'sfuAddress': '10.0.0.5',
                'iceLocalCandidateType': 'host', 'nominatedPairDigest': 'f' * 64,
                'iceBytesSent': 2000, 'iceBytesReceived': 3000,
                'turnSocketObservationSha256': 'a' * 64, 'networkIsolationSha256': 'b' * 64}
        with self.assertRaises(ValueError):
            ANDROID.relay(bare, original, native, 'RESTORE')
        bare['iceLocalCandidateType'] = 'relay'
        bare['iceBytesReceived'] = 0
        with self.assertRaises(ValueError):
            ANDROID.relay(bare, original, native, 'RESTORE')

    def test_kernel_capture_rejects_missing_allocate_or_truncated_payload(self):
        # A syntactically valid pcap with no packets MUST NOT imply a relay from config.
        empty = (b'\xd4\xc3\xb2\xa1' + (2).to_bytes(2, 'little') +
                 (4).to_bytes(2, 'little') + b'\x00' * 8 + (512).to_bytes(4, 'little') + (276).to_bytes(4, 'little'))
        with self.assertRaises(ValueError):
            ANDROID._pcap_events(empty, '10.0.0.2', '10.0.0.3', '10.0.0.4')
        with self.assertRaises(ValueError):
            ANDROID._pcap_events(empty + b'\x00' * 8, '10.0.0.2', '10.0.0.3', '10.0.0.4')

    def test_pcap_requires_real_allocate_channelbind_nomination_and_bidirectional_srtp(self):
        client, turn, sfu = '10.0.0.2', '10.0.0.3', '10.0.0.4'
        def attr(number, value):
            return number.to_bytes(2, 'big') + len(value).to_bytes(2, 'big') + value + b'\x00' * (-len(value) % 4)
        def stun(kind, transaction, attrs=b''):
            return kind.to_bytes(2, 'big') + len(attrs).to_bytes(2, 'big') + b'\x21\x12\xa4\x42' + transaction + attrs
        def channel(inner):
            return b'\x40\x01' + len(inner).to_bytes(2, 'big') + inner
        def packet(outgoing, payload):
            src, dst = (client, turn) if outgoing else (turn, client)
            sport, dport = (40000, 3478) if outgoing else (3478, 40000)
            udp = sport.to_bytes(2, 'big') + dport.to_bytes(2, 'big') + (8 + len(payload)).to_bytes(2, 'big') + b'\x00\x00' + payload
            header = b'\x45\x00' + (20 + len(udp)).to_bytes(2, 'big') + b'\x00' * 5 + b'\x11' + b'\x00\x00' + ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed
            frame = b'\x08\x00' + b'\x00' * 18 + header + udp
            return b'\x00' * 8 + len(frame).to_bytes(4, 'little') * 2 + frame
        tx_a, tx_b, tx_n = b'A' * 12, b'B' * 12, b'N' * 12
        peer = b'\x00\x01' + (50000 ^ 0x2112).to_bytes(2, 'big') + bytes(a ^ b for a, b in zip(ipaddress.IPv4Address(sfu).packed, b'\x21\x12\xa4\x42'))
        binding = attr(0x000c, b'\x40\x01\x00\x00') + attr(0x0012, peer)
        flow = [packet(True, stun(0x0003, tx_a)), packet(False, stun(0x0103, tx_a)),
                packet(True, stun(0x0009, tx_b, binding)), packet(False, stun(0x0109, tx_b)),
                packet(True, channel(stun(0x0001, tx_n, attr(0x0025, b''))))]
        flow += [packet(direction, channel(b'\x80' + b'E' * 127)) for _ in range(10) for direction in (True, False)]
        header = b'\xd4\xc3\xb2\xa1' + (2).to_bytes(2, 'little') + (4).to_bytes(2, 'little') + b'\x00' * 8 + (512).to_bytes(4, 'little') + (276).to_bytes(4, 'little')
        observed = ANDROID._pcap_events(header + b''.join(flow), client, turn, sfu)
        self.assertEqual(observed['iceLocalCandidateType'], 'relay')
        self.assertEqual(observed['iceBytesSent'], 1280)
        self.assertEqual(observed['iceBytesReceived'], 1280)
        with self.assertRaises(ValueError):
            ANDROID._pcap_events(header + b''.join(flow[:4] + flow[5:]), client, turn, sfu)

    def test_android_guest_kernel_rule_requires_actual_destination_port_and_verdict(self):
        chain = 'P0V3F123456789ABC'
        rule = '-A ' + chain + ' -d 10.0.0.3/32 -p udp -m udp --dport 3478 -j ACCEPT'
        self.assertTrue(ANDROID._guest_rule(rule, chain, '10.0.0.3', 'udp', 3478, 'ACCEPT'))
        for forged in ('-A ' + chain + ' -m comment --comment allow-udp-3478 -j ACCEPT',
                       rule.replace('10.0.0.3/32', '10.0.0.4/32'),
                       rule.replace('--dport 3478', '--dport 7880'),
                       rule.replace('-j ACCEPT', '-j DROP')):
            self.assertFalse(ANDROID._guest_rule(forged, chain, '10.0.0.3', 'udp', 3478, 'ACCEPT'))

    def test_guest_dns_refuses_foreign_or_public_host_resolution(self):
        android = {'adb': '/usr/bin/adb', 'serial': 'emulator-5554'}
        with patch.object(ANDROID, 'device', return_value=b'8.8.8.8\n'):
            with self.assertRaises(ValueError):
                ANDROID.guest_dns(android, '10.2.0.3')

    def test_original_guest_firewall_uncertain_intent_blocks_every_adb_mutation_on_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / 'android-turn-policy.json'
            marker.write_text('{"original":"uncertain"}')
            marker.chmod(0o600)
            lease = ANDROID.GuestTurnLease.__new__(ANDROID.GuestTurnLease)
            lease.intent = marker
            lease.policy = {'role': 'owner'}
            lease.android = {'adb': '/usr/bin/adb', 'serial': 'emulator-5554'}
            with patch.object(ANDROID, 'device', side_effect=AssertionError('guest mutation attempted')) as adb:
                with self.assertRaises(FileExistsError):
                    with lease:
                        pass
            adb.assert_not_called()
            self.assertEqual(marker.read_text(), '{"original":"uncertain"}')

    def test_private_ui_screenshot_is_pinned_original_png_and_never_credential_screen(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'original-room.png'
            image = (b'\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR' +
                     (1080).to_bytes(4, 'big') + (1920).to_bytes(4, 'big') + b'P' * 1024)
            fake = types.SimpleNamespace(returncode=0, stdout=image, stderr=b'')
            with patch.object(ANDROID.subprocess, 'run', return_value=fake) as worker:
                digest = ANDROID.screenshot({'adb': '/usr/bin/adb', 'serial': 'emulator-5554'}, output)
                self.assertEqual(digest, ANDROID.sha(image))
                self.assertEqual(output.read_bytes(), image)
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)
                self.assertIn('screencap', worker.call_args.args[0])
                with self.assertRaises(FileExistsError):
                    ANDROID.screenshot({'adb': '/usr/bin/adb', 'serial': 'emulator-5554'}, output)
                self.assertEqual(worker.call_count, 2)

    def test_uncertain_effects_never_result_in_assertion_success(self):
        with self.assertRaises(ValueError):
            ANDROID.need(False, 'lost Android call acknowledgement')
        with self.assertRaises(ValueError):
            ANDROID.need(False, 'original key was replaced')


if __name__ == '__main__':
    unittest.main()

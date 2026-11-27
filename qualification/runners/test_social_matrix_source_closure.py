#!/usr/bin/env python3
"""Pure source-closure checks; no imports of effectful adapters or native actions."""
import ast
import hashlib
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent
CASES = ROOT.parent / 'cases' / 'manifest.json'
SCRIPT = ROOT.parent / 'scripts' / 'LiveKitBrowserProbe.java'
MATRIX_SCRIPT = ROOT.parent / 'scripts' / 'MatrixIdentityBrowserProbe.java'
MATRIX = ROOT / 'matrix_qualified.py'
ANDROID = ROOT / 'matrix_android_qualified.py'
LIVEKIT = ROOT / 'livekit-native.py'
NATIVE_WRAPPERS = ('element-native.py', 'element-browser.py', 'synapse-native.py',
                   'matrix-authentication-service-native.py',
                   'matrix-authentication-service-browser.py')
ANDROID_WRAPPERS = ('element-android.py', 'synapse-android.py',
                    'matrix-authentication-service-android.py', 'livekit-android.py')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pin(source, name):
    text = source.read_text()
    match = re.search(r"\b" + re.escape(name) + r"\s*=\s*['\"]([a-f0-9]{64})['\"]", text)
    if not match:
        raise AssertionError(f'{source.name}: missing strict {name} pin')
    return match.group(1)


class SocialMatrixSourceClosure(unittest.TestCase):
    def test_exact_transitive_runner_byte_pins(self):
        matrix_sha = digest(MATRIX)
        self.assertEqual(pin(MATRIX, 'R9_PROBE_SHA256'), digest(MATRIX_SCRIPT))
        for name in NATIVE_WRAPPERS:
            source = (ROOT / name).read_text()
            self.assertIn(matrix_sha, source, name)
            self.assertIn('helper.read_bytes()', source, name)
        for name in ANDROID_WRAPPERS:
            self.assertEqual(pin(ROOT / name, 'HELPER_SHA256'), digest(ANDROID), name)
            self.assertIn('helper.read_bytes()', (ROOT / name).read_text(), name)
        self.assertEqual(pin(LIVEKIT, 'MATRIX_HELPER_SHA'), matrix_sha)
        self.assertIn('helper.read_bytes()', LIVEKIT.read_text())
        self.assertEqual(pin(ROOT / 'livekit-browser.py', 'LIVEKIT_NATIVE_SHA'), digest(LIVEKIT))
        self.assertIn('path.read_bytes()', (ROOT / 'livekit-browser.py').read_text())
        self.assertEqual(pin(LIVEKIT, 'PROBE_SHA'), digest(SCRIPT))

    def test_livekit_selected_r9_topology_and_namespace_paths(self):
        source = LIVEKIT.read_text()
        module = ast.parse(source)
        calls = [node for node in ast.walk(module) if isinstance(node, ast.Call) and
                 isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and
                 node.func.value.id == 'm' and node.func.attr in ('canonical_topology', 'qclient_topology')]
        self.assertEqual(len(calls), 4)
        self.assertEqual([len(node.args) for node in calls if node.func.attr == 'canonical_topology'], [6, 6])
        self.assertEqual([len(node.args) for node in calls if node.func.attr == 'qclient_topology'], [7, 7])
        self.assertIn("context['executionMode'] == mode", source)
        self.assertIn("'canonical-shared-core-v3'", source)
        self.assertIn("'https://matrix-rtc.datamancy.net/'", source)
        self.assertNotIn('https://rtc.datamancy.net', source)
        self.assertIn("mode == 'QCLIENT_RUNNER'", source)
        self.assertIn("browser if mode == 'QCLIENT_RUNNER'", source)
        self.assertIn("args = child if mode == 'QCLIENT_RUNNER'", source)
        self.assertIn("m.canonical_pins(context, client['State']['Pid'], address)", source)
        self.assertIn("source == original['feature']", source)
        self.assertIn('forcedTurnRelayObserved', source)
        self.assertIn('wrongMediaKeyDenied', source)
        self.assertIn('originalClientMediaKeyFile', source)
        self.assertIn('originalRtcRoomProofFile', source)
        self.assertIn('originalRtcRoomProofSha256', source)
        self.assertNotIn('/twirp/livekit.RoomService/', source)
        self.assertNotIn('p0v3-scoped-room-admin', source)
        self.assertNotIn('local-livekit', source)
        self.assertIn('clientMediaE2eeVerified', source)

    def test_manifest_pins_full_livekit_runtime_driver_closure(self):
        cases = json.loads(CASES.read_text())['cases']
        selected = [case for case in cases if case['serviceId'] == 'livekit'
                    and case['variant'] in ('NATIVE', 'BROWSER')]
        self.assertEqual({case['variant'] for case in selected}, {'NATIVE', 'BROWSER'})
        for case in selected:
            files = set(case['runnerFiles']) | {case['adapter']}
            self.assertTrue({'runners/matrix_qualified.py', 'runners/livekit-native.py',
                             'scripts/LiveKitBrowserProbe.java'} <= files,
                            f"{case['variant']} omits original RTC helper/driver from candidate hash closure")
        selected_urls = [case['url'] for case in cases if case['serviceId'] == 'livekit'
                         and case['variant'] in ('BROWSER', 'API34', 'API36')]
        self.assertEqual(selected_urls, ['https://matrix-rtc.datamancy.net/'] * 3)
        driver = SCRIPT.read_text()
        self.assertIn('https://matrix-rtc.datamancy.net', driver)
        self.assertNotIn('https://rtc.datamancy.net', driver)
        self.assertIn('origin.equals(SELECTED_ORIGIN) || origin.equals(LEGACY_ORIGIN)', driver)
        self.assertIn('origin.equals(LEGACY_ORIGIN) ? u.getPort() == 8443 : u.getPort() == -1', driver)
        self.assertIn('wrongMediaKeyDenied', driver)
        self.assertIn('forcedTurnRelayObserved', driver)


if __name__ == '__main__':
    unittest.main()

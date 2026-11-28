#!/usr/bin/python3
"""Pure/offline tests: no namespaces, devices, servers, SDK or network."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('guest_android', HERE / 'guest-android.py')
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

PKG = 'io.heckel.ntfy'
PIN = {'packageName': PKG, 'serviceIds': ['a', 'b'], 'repository': 'one/two', 'tag': 'v1',
       'asset': 'client.apk', 'minApi': 24, 'sha256': g.qualified.digest(b'apk'), 'signerSha256': 'b' * 64}


def fixture(pins=None):
    return {k: json.dumps(v) for k, v in zip(g.CASE_NAMES, (
        {'schemaVersion': 2, 'cases': [{'serviceId': name, 'variant': f'API{api}', 'surface': 'ANDROID', 'journey': 'workflow'}
                                      for name in ('a', 'b', 'c') for api in g.API]},
        {'schemaVersion': 1, 'targets': [{'target': name, 'androidRequired': True} for name in ('a', 'b', 'c')]},
        {'schemaVersion': 1, 'apps': [PIN] if pins is None else pins}))}


class GuestAndroidTest(unittest.TestCase):
    def test_case_map_retains_missing_pins_and_shared_apk(self):
        rows, pins = g.catalog(fixture())
        self.assertEqual(len(rows), 6)
        self.assertIs(pins['a'], pins['b'])
        self.assertNotIn('c', pins)

    def test_case_map_refuses_missing_variant_or_duplicate_pin(self):
        source = fixture()
        manifest = json.loads(source['manifest.json'])
        manifest['cases'].pop()
        source['manifest.json'] = json.dumps(manifest)
        for bad in (source, fixture([PIN, dict(PIN, packageName='other.app')]), fixture([dict(PIN, signerSha256='bad')])):
            with self.assertRaises(ValueError):
                g.catalog(bad)

    def test_cache_missing_mismatch_and_exact_pin(self):
        with tempfile.TemporaryDirectory() as d:
            cache = Path(d)
            apk = cache / 'one_two-v1-client.apk'
            self.assertEqual(g.apk_path(cache, PIN), ('missing-apk', None))
            apk.write_bytes(b'not-the-pin')
            self.assertEqual(g.apk_path(cache, PIN), ('apk-pin-mismatch', None))
            apk.write_bytes(b'apk')
            self.assertEqual(g.apk_path(cache, PIN), (None, apk))
            apk.rename(cache / 'other.apk')
            apk.symlink_to('other.apk')
            self.assertEqual(g.apk_path(cache, PIN), ('apk-pin-mismatch', None))

    def test_publisher_cache_name_still_requires_exact_unique_pin(self):
        pin = dict(PIN, repository='publisher description', sourceUrl='https://example.invalid/client.apk')
        with tempfile.TemporaryDirectory() as d:
            cache = Path(d)
            one = cache / 'publisher-download-client.apk'
            one.write_bytes(b'apk')
            (cache / 'wrong-client.apk').write_bytes(b'wrong')
            self.assertEqual(g.apk_path(cache, pin), (None, one))
            (cache / 'client.apk').write_bytes(b'apk')
            self.assertEqual(g.apk_path(cache, pin), ('refused-ambiguous-apk', None))

    def test_foreground_requires_exact_app_in_resumed_and_focus(self):
        resumed = f' topResumedActivity=ActivityRecord{{aa u0 {PKG}/.MainActivity t5}}'
        focus = f' mCurrentFocus=Window{{bb u0 {PKG}/.MainActivity}}'
        self.assertTrue(g.foreground(resumed, focus, PKG))
        self.assertFalse(g.foreground(resumed, focus.replace(PKG, PKG + '.lookalike'), PKG))
        self.assertFalse(g.foreground(resumed, ' mCurrentFocus=null', PKG))
        self.assertFalse(g.foreground(resumed.replace('topResumedActivity', 'mLastPausedActivity'), focus, PKG))

    def test_expected_view_requires_real_visible_owned_node(self):
        def xml(package=PKG, bounds='[1,2][3,4]', text='Add subscription', visible='true'):
            return f'<hierarchy><node package="{package}" text="{text}" visible-to-user="{visible}" bounds="{bounds}"/></hierarchy>'
        pat = g.VIEWS[PKG][1]
        self.assertTrue(g.expected_view(xml(), PKG, pat))
        for bad in (xml(package='com.android.systemui'), xml(bounds='[0,0][0,0]'), xml(text='Splash'),
                    xml(visible='false'), 'Add subscription', '<!DOCTYPE hierarchy>' + xml()):
            self.assertFalse(g.expected_view(bad, PKG, pat))

    def test_launch_does_not_fall_back_to_other_packages_or_drive_onboarding(self):
        with patch.object(g, 'device', return_value=(0, 'other.app/.Main')) as adb:
            self.assertEqual(g.launch(PKG)['status'], 'refused-launch-resolver')
            self.assertEqual(adb.call_count, 1)
        with patch.object(g, 'device', side_effect=[(0, PKG + '/.Main'), (0, 'Starting: Intent { }')]) as adb, \
                patch.object(g, 'adb_foreground', return_value=(False, True)), patch.object(g.time, 'sleep'):
            result = g.launch(PKG)
            self.assertEqual(result['status'], 'refused-system-permission-prompt')
            self.assertEqual(adb.call_count, 2)  # Resolve and launch only; no taps or permission changes.

    def test_launch_requires_view_bracketed_by_foreground(self):
        xml = f'<hierarchy><node package="{PKG}" content-desc="Add subscription" bounds="[0,0][1,1]"/></hierarchy>'
        for still_focused in (True, False):
            with patch.object(g, 'device', side_effect=[(0, PKG + '/.Main'), (0, 'Starting: Intent { }'), (0, '')]), \
                    patch.object(g, 'get', side_effect=['', xml]), \
                    patch.object(g, 'adb_foreground', side_effect=[(True, False), (still_focused, False)]), \
                    patch.object(g.time, 'sleep'), patch.object(g.time, 'monotonic', side_effect=[0, 0, 31]):
                result = g.launch(PKG)
                self.assertEqual(result['status'], 'offline-ui-observed' if still_focused else 'expected-view-not-observed')
                self.assertEqual('view' in result, still_focused)

    def test_wrong_abi_and_failed_readback_never_launch(self):
        with tempfile.TemporaryDirectory() as d, patch.object(g, 'apk_path', return_value=(None, Path('/some.apk'))), \
                patch.object(g.qualified, 'android_provenance', return_value={}), \
                patch.object(g.qualified, 'command', return_value=f"package: name='{PKG}'\nnative-code: 'arm64-v8a'"), \
                patch.object(g.qualified, 'installed_android', side_effect=ValueError), \
                patch.object(g, 'device', return_value=(0, 'Success')) as adb, patch.object(g, 'launch') as launch:
            root = Path(d) / 'readback'
            self.assertEqual(g.smoke(copy.deepcopy(PIN), {}, 34, {'guestAbis': ['x86_64']}, root)['status'], 'abi-incompatible')
            adb.assert_not_called()
            self.assertEqual(g.smoke(PIN, {}, 34, {'guestAbis': ['x86_64', 'arm64-v8a']}, root)['status'], 'installed-readback-refused')
            launch.assert_not_called()


if __name__ == '__main__':
    unittest.main()

import json
from pathlib import Path
import runpy
import tempfile
import unittest

SUITE = Path(__file__).resolve().parents[1]
inv = runpy.run_path(str(SUITE/'scripts/guest-case-inventory.py'))


class GuestCaseInventory(unittest.TestCase):
    def test_current_release_does_not_score_providers_or_restore(self):
        result = inv['report'](inv['SELECTION'])
        self.assertEqual('declarations-only', result['kind'])
        self.assertEqual((36, 25, 32), (result['selected'], result['matched'], result['variants']))
        self.assertEqual(11, len(result['providersNotScored']))
        for name, contract in result['providersNotScored'].items():
            self.assertEqual('contract-only', contract['status'])
            self.assertFalse(result['products'][name]['cases'])
        self.assertNotIn('bothPhasesWithFiles', result)

    def test_driver_bytes_are_bound_to_the_plan(self):
        import hashlib
        for app, product in inv['report'](inv['SELECTION'])['products'].items():
            for case in product['cases']:
                path = SUITE/'journeys'/app/case['driver']
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), case['driverSha256'])

    def test_filter_by_exact_revision_never_credits_other_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            selection = Path(tmp)/'profile.json'
            def report(*refs):
                selection.write_text(json.dumps(dict(schemaVersion=1, fragments=refs)))
                return inv['report'](selection)
            ref = 'v3/homeassistant/r1'
            self.assertEqual(2, report(ref)['variants'])
            for invalid in ((), (ref, ref), ('v3/homeassistant/r999',), ('../homeassistant/r1',)):
                with self.assertRaises(ValueError):
                    report(*invalid)

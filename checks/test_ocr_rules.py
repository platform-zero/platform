"""Offline policy checks. Review runs must not be a dependency of the test suite."""
import json
import unittest

import ocr_rules


class ReviewPolicy(unittest.TestCase):
    def test_project_rules_match_reviewed_table(self):
        actual = json.loads(ocr_rules.OUTPUT.read_bytes())
        self.assertEqual(actual, ocr_rules.render(ocr_rules.DOCUMENT.read_text()),
                         'regenerate with python3 -IB checks/ocr_rules.py')
        for entry in actual['rules']:
            for number in range(1, 13):
                self.assertIn(f'P0-{number:02d}:', entry['rule'])
        # First match wins. Merging JSON/YAML built-ins would reintroduce ignore-values guidance.
        data, code = actual['rules'][-2:]
        self.assertEqual(data['path'], '**/*.{json,json5,jsonc,yaml,yml}')
        self.assertFalse(data.get('merge_system_rule'))
        self.assertEqual(code['path'], '**/*')
        self.assertTrue(code['merge_system_rule'])

    def test_missing_or_duplicate_rule_refused(self):
        text = ocr_rules.DOCUMENT.read_text()
        for replacement in ('', 'P0-01'):
            with self.assertRaises(ValueError):
                ocr_rules.render(text.replace('P0-02', replacement))

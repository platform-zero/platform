"""The inventory reports declarations (including missing coverage), never test passes."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

script = Path(__file__).resolve().parents[1] / 'scripts/guest-case-inventory.py'
spec = importlib.util.spec_from_file_location('inventory', script)
inv = importlib.util.module_from_spec(spec); spec.loader.exec_module(inv)


class GuestCaseInventory(unittest.TestCase):
    def test_real_selection_and_no_implicit_alias(self):
        r = inv.report(inv.SELECTION, inv.MANIFEST, inv.SUITE)
        self.assertEqual(r['kind'], 'declarations-only')
        selected = json.loads(inv.SELECTION.read_bytes())['fragments']
        self.assertEqual(sorted(p['ref'] for p in r['products'].values()), sorted(selected))
        self.assertIn('keykeeper', r['otherManifestTargets'])
        self.assertTrue(all(v['key'].startswith('openbao--') for v in r['products']['openbao']['cases']))
        variants = [v for p in r['products'].values() for v in p['cases']]
        self.assertTrue(variants)
        self.assertTrue(all(v['key'].endswith('--HEADLESS--NATIVE') and 'passed' not in v for v in variants))

    def test_native_manifest_does_not_advertise_unimplemented_phases(self):
        manifest = json.loads(inv.MANIFEST.read_bytes())
        self.assertEqual([], manifest['applianceCases'])
        self.assertTrue(all(t['surfaces'] == ['HEADLESS'] for t in manifest['targets']))
        self.assertEqual({('HEADLESS', 'NATIVE')}, {(c['surface'], c['variant']) for c in manifest['cases']})
        phases = {c['serviceId']: c['implementedPhases'] for c in manifest['cases']}
        for service in ('huly', 'identity-onboarding', 'jupyter-notebook', 'jupyterhub', 'keycloak', 'onlyoffice'):
            with self.subTest(service=service):
                self.assertEqual([], phases[service])

    def test_selected_phase_entrypoints_are_directly_executable(self):
        selected = inv.report(inv.SELECTION, inv.MANIFEST, inv.SUITE)['products']
        manifest = json.loads(inv.MANIFEST.read_bytes())
        rows = manifest['cases'] + manifest['applianceCases']
        for row in rows:
            if row['serviceId'] in selected and row['implementedPhases']:
                for name in (row['runner'], row['adapter']):
                    with self.subTest(case=(row['serviceId'], row['variant']), file=name):
                        self.assertTrue(os.access(inv.SUITE / name, os.X_OK), name)

    def test_missing_runner_phase_and_undeclared_product_are_not_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp); selection, manifest = d/'selection', d/'manifest'
            selection.write_text(json.dumps({'schemaVersion': 1, 'fragments': ['v3/example/r1','v3/other/r1']}))
            base = dict(serviceId='example', journey='workflow', surface='HEADLESS', variant='NATIVE',
                        runner='runner', adapter='adapter', runnerFiles=['asset'], implementedPhases=['INSTALL','RESTORE'],
                        assertions=['made-original'], restoreAssertions=['read-original'])
            (d/'runner').touch(); (d/'adapter').touch()
            def check(row):
                manifest.write_text(json.dumps(dict(schemaVersion=2, targets=[{'serviceId':'example'}], cases=[row])))
                return inv.report(selection, manifest, d)
            r = check(base)
            self.assertEqual((r['matched'], r['variants'], r['bothPhasesWithFiles']), (1, 1, 0))
            variant = r['products']['example']['cases'][0]
            self.assertEqual(variant['missingFiles'], ['asset'])
            self.assertEqual((variant['adapter'], variant['installAssertions'], variant['restoreAssertions']),
                             ('adapter', ['made-original'], ['read-original']))
            self.assertEqual(r['products']['other']['cases'], [])
            (d/'asset').touch(); self.assertEqual(check(dict(base, implementedPhases=[]))['bothPhasesWithFiles'], 0)
            self.assertEqual(check(base)['bothPhasesWithFiles'], 1)
            with self.assertRaises(ValueError): check(dict(base, runner='../elsewhere'))
            with self.assertRaisesRegex(ValueError, 'expected a native case'):
                check(dict(base, variant='unknown'))
            manifest.write_text(json.dumps(dict(schemaVersion=2, targets=[{'serviceId':'example'}], cases=[base, base])))
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                inv.report(selection, manifest, d)
            manifest.write_text(json.dumps(dict(schemaVersion=2, targets=[{'serviceId':'example'}], cases=[], applianceCases=[base])))
            with self.assertRaisesRegex(ValueError, 'unexpected additional cases'):
                inv.report(selection, manifest, d)

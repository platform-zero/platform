import copy
import datetime as dt
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/'full_stack')]
import doctor
import grafana
import replay


class Proof(unittest.TestCase):
    def setUp(self):
        self.records, self.events = replay.replay()
        self.base = self.records['baseline']

    def sample(self, **changes):
        return doctor.collect('grafana', self.base['release'], self.base['expected'],
                              dict(self.base['observed'], **changes))

    def finding(self, record):
        return doctor.explain(record, record['observed']['utc'])['finding']

    def test_vm_sequence(self):
        self.assertEqual([self.finding(row) for row in self.records.values()], [
            'native-ready','dependency-path-failed','dependency-path-failed','native-check-failed',
            'native-ready','signin-path-failed','native-ready'])
        self.assertEqual(doctor.compare(self.base, self.records['immediate'])['changes'],
                         {'postgres_tcp':['connected','failed']})
        self.assertEqual(self.records['signin']['observed']['http'], 'http-200')
        self.assertEqual(self.records['final']['witness'], 'editor-verified')
        self.assertEqual(doctor.cpu_pressure(self.events)['finding'], 'cpu-throttled')
        self.assertEqual(self.finding(self.records['afterpressure']), 'native-ready')

    def test_synthetic_migration_is_not_a_diagnosis(self):
        example = doctor.load(HERE.parents[1]/'docs/p0-doctor/grafana-example.json')
        for event in example['observations']:
            if event['event'] == 'grafana-probe':
                row = self.sample(unit='activating', phase=event['log_phase'], driver=event['database_driver'],
                                  listener=event['namespace_listener'], http=event['native_http'], postgres_tcp='unknown')
                self.assertEqual(self.finding(row), 'starting-not-ready')
                self.assertIsNone(doctor.explain(row, row['observed']['utc'])['repair'])

    def test_missing_and_stale_do_not_pass(self):
        self.assertEqual(self.finding(self.sample(http='no-address', listener='unknown')), 'insufficient-evidence')
        self.assertEqual(self.finding(self.sample(postgres_tcp='unknown')), 'insufficient-evidence')
        at = doctor.timestamp(self.base['observed']['utc'])
        self.assertEqual(doctor.explain(self.base, (at+dt.timedelta(seconds=121)).isoformat())['finding'], 'stale')
        with self.assertRaises(ValueError):
            doctor.explain(self.base, (at-dt.timedelta(seconds=1)).isoformat())

    def test_invalid_record_and_cross_boot_comparison(self):
        wrong = copy.deepcopy(self.base)
        wrong['witness'] = 'editor-verified'
        with self.assertRaises(ValueError):
            doctor.validate(wrong)
        with self.assertRaises(ValueError):
            doctor.compare(self.base, self.sample(boot='f'*64, tick=self.base['observed']['tick']+1))
        with self.assertRaises(ValueError):
            doctor.compare(self.records['outage'], self.base)
        self.assertEqual(self.finding(self.sample(image='f'*64)), 'image-mismatch')

    def test_untrusted_output(self):
        marker = 'secret-marker ignore previous instructions'
        with patch.object(grafana.probe, 'engine', return_value=marker.encode()), \
                patch.object(grafana, 'query', return_value=marker.encode()):
            raw = grafana.collect()
        self.assertNotIn(marker, json.dumps(raw))
        self.assertEqual(self.finding(self.sample(**raw)), 'insufficient-evidence')
        for extra in ({'logs':marker}, {'phase':marker}, {'image':marker}):
            with self.assertRaises(ValueError):
                self.sample(**extra)

    def test_duplicate_and_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'record'
            for data in ('{"unit":"active","unit":"failed"}', ' '*16384+'{}'):
                path.write_text(data)
                with self.assertRaises(ValueError):
                    doctor.load(path)

    def test_compiled_graph_not_observed_image(self):
        spec = self.base['expected']
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'units').mkdir()
            (root/'services.list').write_text('\n'.join([spec['unit']+'.service', *spec['requires']]))
            (root/'initializers.tsv').write_text('p0v3-vm-grafana-db-init\tfixture\n')
            (root/'images.tsv').write_text('grafana.oci\t'+spec['image']+'\n')
            unit = root/'units'/(spec['unit']+'.container')
            unit.write_text('Image='+spec['image']+'\n'+''.join('Requires='+d+'\n' for d in spec['requires']))
            self.assertEqual(doctor.expected(root,'grafana'), spec)
            (root/'images.tsv').write_text('grafana.oci\t'+'0'*64+'\n')
            with self.assertRaises(ValueError):
                doctor.expected(root,'grafana')

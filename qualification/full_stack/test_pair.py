"""Offline control-flow tests; no result from these tests is qualification evidence."""
import contextlib
import json
from pathlib import Path
import tempfile
import unittest
import uuid
from types import SimpleNamespace

from pair import FixtureConflict, required_cases, run_pair


class PairTest(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.image = self.work/'stand-in'
        self.image.write_bytes(b'not a guest')
        self.output = self.work/'evidence'
        self.events = []

    def site(self, reused=False, dirty=False):
        @contextlib.contextmanager
        def boot(image, number):
            self.events.append(('boot', number))
            try:
                yield SimpleNamespace(site_id=str(uuid.UUID(int=1 if reused else number)), number=number)
            finally:
                self.events.append(('stop', number))
                if dirty:
                    raise RuntimeError('shutdown not clean')
        return boot

    def case(self, site, case):
        self.events.append((site.number, case))

    def result(self):
        return json.loads((self.output/'result.json').read_text())

    def test_one_site_per_pass_not_per_case(self):
        self.assertTrue(run_pair(self.image, self.output, self.site(), self.case))
        self.assertEqual(self.events, [event for n in (1,2) for event in
                         [('boot', n), *((n,c) for c in required_cases()), ('stop', n)]])
        self.assertEqual(self.result()['status'], 'passed')

    def test_wrong_image_is_refused_before_creating_evidence_or_booting(self):
        with self.assertRaisesRegex(ValueError, 'required SHA-256'):
            run_pair(self.image, self.output, self.site(), self.case, expected_sha256='0'*64)
        self.assertFalse(self.output.exists())
        self.assertEqual(self.events, [])

    def test_blocked_case_is_never_filled_by_a_scoped_result(self):
        def run(site, case):
            if case == ('mailserver', 'web'):
                raise FixtureConflict('incompatible-profile')
            self.case(site, case)
        self.assertFalse(run_pair(self.image, self.output, self.site(), run))
        for site in self.result()['sites']:
            self.assertEqual(site['lifecycle'], 'clean')
            self.assertEqual([r['journey'] for r in site['cases'] if r['status']=='blocked'], ['mailserver'])

    def test_failure_message_never_reaches_receipt(self):
        def run(site, case):
            raise RuntimeError('synthetic-private-detail')
        self.assertFalse(run_pair(self.image, self.output, self.site(), run))
        self.assertNotIn('synthetic-private-detail', str(self.result()))

    def test_observer_loss_stops_dispatch_and_preserves_undispatched_rows(self):
        def run(site, case):
            self.case(site, case)
            site.usable = False
        self.assertFalse(run_pair(self.image, self.output, self.site(), run))
        self.assertEqual(self.events, [('boot',1),(1,required_cases()[0]),('stop',1)])
        record, = self.result()['sites']
        self.assertEqual(record['lifecycle'], 'failed')
        self.assertEqual([r['status'] for r in record['cases']], ['failed']+['not-run']*(len(required_cases())-1))

    def test_lost_observer_wire_leaves_remaining_rows_not_run(self):
        def run(site, case):
            self.case(site, case)
            site.usable = False
            raise RuntimeError('observer disconnected')
        self.assertFalse(run_pair(self.image,self.output,self.site(),run))
        record, = self.result()['sites']
        self.assertEqual(record['reason'],'observer-wire-unavailable')
        self.assertEqual([r['status'] for r in record['cases']],['failed']+['not-run']*31)
        self.assertEqual(self.events,[('boot',1),(1,required_cases()[0]),('stop',1)])

    def test_reused_site_rejected_before_second_action(self):
        self.assertFalse(run_pair(self.image,self.output,self.site(reused=True),self.case))
        self.assertFalse(any(e[0]==2 for e in self.events))

    def test_unclean_exit_stops_before_next_site(self):
        self.assertFalse(run_pair(self.image,self.output,self.site(dirty=True),self.case))
        self.assertEqual(len(self.result()['sites']),1)
        self.assertEqual(self.result()['sites'][0]['lifecycle'],'failed')


if __name__ == '__main__':
    unittest.main()

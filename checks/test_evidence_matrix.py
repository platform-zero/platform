"""Offline controls only. No fixture, privileged lane, or past report."""
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import evidence_matrix as em


class Matrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = json.loads(subprocess.check_output([em.ROOT / 'check', 'list', '--json']))
        cls.plan = em.diagnostic('integrated-sso', ['seafile.share-revoke'])
        cls.image = 'a' * 64
        cls.site = '786a3b2e-3760-4a2d-b43f-2b407a852432'

    def diagnostic(self, status='observed'):
        return dict(tier='targeted-diagnostic-only', authMode='sso', profile='integrated-sso',
                    siteProfile='disposable', siteId=self.site, lifecycle='clean', imageSha256=self.image,
                    behaviors=['seafile.share-revoke'], runnerSha256=self.plan['runnerSha256'],
                    planSha256=self.plan['planSha256'], cases=[dict(journey='seafile', client='web', status=status)])

    def test_case_never_promotes_witnesses_or_other_scopes(self):
        outcomes = em.case_results(self.diagnostic(), self.image, self.site)
        products = em.matrix(self.index, em.inventory_controls(self.index), outcomes)['products']
        self.assertEqual(len(products), 37)
        self.assertIn('workplace', products)
        self.assertTrue(products['donetick']['returnProbe'])
        self.assertIsNone(products['seafile']['returnProbe'])
        cases = products['seafile']['cases']
        self.assertEqual([(c['profile'], c['channel']) for c in cases if c['status'] == 'observed'],
                         [('integrated-sso', 'web')])
        self.assertTrue(all(w['status'] == 'unverified' for c in cases for w in c['witnesses']))
        self.assertTrue(all(r['restore'] == r['reboot'] == 'unverified' for r in products['seafile']['lifecycle']))
        self.assertEqual(products['keycloak']['exclusions'][0]['reason'], 'unsupported-direct')
        self.assertEqual(products['postgres']['cases'][0]['status'], 'contract-only')

    def test_pair_requires_distinct_complete_sites_and_current_binding(self):
        from pair import pair_binding, required_cases, services_record
        cases = required_cases(True)
        sites = [dict(number=i, siteId=f'9f4b7958-7e78-42f4-ba68-{i:012x}', lifecycle='clean', cases=[
            dict(journey=j, client=c, status='observed') for j,c in cases]) for i in range(1,11)]
        doc = dict(schema=4, status='passed', authMode='sso', imageSha256=self.image, sites=sites,
                   tier='full-stack', **pair_binding(cases, False, self.image, 'c'*64))
        for site in sites:
            site['events']=services_record(site['siteId'],doc['runnerSha256'])
        profile, outcomes = em.pair_results(doc, self.image)
        self.assertEqual((profile, len(outcomes)), ('integrated-sso', 32))
        events=sites[0]['events']
        self.assertEqual(len(events),74)
        for wrong in (events[:-1],events[::-1],events+events[-1:],sites[1]['events'],
                      [e for e in events if not e.startswith('CA Android')],
                      [e for e in events if 'gateway' not in e]):
            with self.assertRaises(ValueError):
                em.pair_results(doc | dict(sites=[sites[0] | dict(events=wrong),*sites[1:]]),self.image)
        for delta in (dict(sites=sites[:2]), dict(sites=sites[:9]), dict(schema=2), dict(requiredSites=2),
                      dict(schema=3), dict(executor='host'), dict(androidSha256='d'*64),
                      dict(vcpus=6), dict(vcpus=10.0), dict(commissioningSeconds=8100.0),
                      dict(commissioningSeconds=1900), dict(siteStorage='rotational'),
                      dict(pairPlanSha256='a'*64), dict(runnerSha256='b'*64),
                      dict(sites=sites[:-1]+[dict(sites[-1],siteId=sites[0]['siteId'])])):
            with self.assertRaises(ValueError):
                em.pair_results(doc | delta, self.image)

    def test_diagnostic_rejects_mixed_attempts_and_stale_inputs(self):
        doc = self.diagnostic()
        for delta in (dict(siteId='00000000-0000-4000-8000-000000000000'), dict(imageSha256='b'*64),
                      dict(planSha256=''), dict(runnerSha256=''), dict(lifecycle='restore'), dict(cases=[]),
                      dict(cases=doc['cases']*2), dict(cases=[dict(doc['cases'][0], phase='setup')]),
                      dict(cases=[dict(doc['cases'][0], client='stock-android')]), dict(profile='small-direct')):
            with self.assertRaises(ValueError):
                em.case_results(doc | delta, self.image, self.site)
        for status in ('blocked', 'failed'):
            self.assertEqual(em.case_results(self.diagnostic(status), self.image, self.site),
                             {'seafile.share-revoke': status})

    def test_duplicate_keys_and_wrong_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'input'
            raw = b'{"x":1,"x":2}'
            path.write_bytes(raw)
            with self.assertRaises(ValueError):
                em.pinned(path, hashlib.sha256(raw).hexdigest())
            path.write_bytes(b'{}')
            with self.assertRaises(ValueError):
                em.pinned(path, '0'*64)

    def test_list_and_partial_execution_are_not_passes(self):
        with self.assertRaises(ValueError):
            em.check_results(self.index, self.index)
        rows = [dict(s, status='passed', exit=0, observed=s['cases']) for s in self.index['suites']
                if s['area'] == 'registry']
        report = dict(self.index, target='registry', suites=rows, summary={'suites': {'passed': len(rows)}})
        self.assertEqual(list(em.check_results(self.index, report).values()).count('passed'), len(rows))
        for delta in (dict(suites=rows[:-1]), dict(suites=rows*2), dict(registrySha256=''),
                      dict(suites=[dict(rows[0], observed=[]), *rows[1:]])):
            with self.assertRaises(ValueError):
                em.check_results(self.index, report | delta)

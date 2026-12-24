"""Unit tests for receipt refusal; these fixtures are not qualification evidence."""
import copy
import unittest
import uuid

from release_receipt import LOCAL, PUBLIC, check, pair_binding, required_cases, required_hosts, unique_keys

PIN='a'*64


def synthetic_receipt(pin=PIN):
    sites=[]
    for i in range(1,11):
        rows=[]
        for case in required_cases(True):
            hosts=required_hosts(case)
            fields=dict(terminalPrivate=True) if not hosts else dict(publicTlsHosts=sorted(hosts&PUBLIC),
                                                                     privateTlsHosts=sorted(hosts&LOCAL))
            rows.append(dict(journey=case[0],client=case[1],status='observed',**fields))
        sites.append(dict(number=i,siteId=str(uuid.uuid4()),lifecycle='clean',cases=rows))
    return dict(schema=3,**pair_binding(required_cases(True), True, pin),status='passed',tier='datamancy-sso-same-link',imageSha256=pin,authMode='sso',offLan=False,sites=sites)


class Receipt(unittest.TestCase):
    def test_structurally_complete_fixture(self):
        check(synthetic_receipt(),PIN)

    def test_rejects_diagnostics_and_substituted_hash(self):
        doc=synthetic_receipt()
        for delta in (dict(tier='targeted-diagnostic-only'),dict(offLan=True),dict(authMode='direct'),
                      dict(status='incomplete'),dict(imageSha256='b'*64),dict(schema=True),
                      dict(schema=2),dict(requiredSites=2),dict(requiredSites=10.0),
                      dict(pairPlanSha256='0'*64),dict(runnerSha256='1'*64)):
            with self.subTest(delta=delta), self.assertRaises(ValueError):check(doc|delta,PIN)
        with self.assertRaises(ValueError):unique_keys([('status','passed'),('status','incomplete')])

    def test_rejects_contradictory_success_evidence(self):
        for field, value in (('transport','ordinary-hairpin'), ('diagnostic',True)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                check(synthetic_receipt() | {field:value}, PIN)
        doc=synthetic_receipt()
        doc['sites'][0]['reason']='observer-wire-unavailable'
        with self.assertRaises(ValueError):check(doc,PIN)
        for i,delta in ((0,dict(terminalPrivate=True)), (0,dict(phase='client-timeout')),
                        (31,dict(publicTlsHosts=False)), (31,dict(attemptedTlsHosts=[])),
                        (31,dict(reason='private-transport'))):
            doc=synthetic_receipt()
            doc['sites'][0]['cases'][i].update(delta)
            with self.subTest(delta=delta), self.assertRaises(ValueError):check(doc,PIN)

    def test_rejects_pooled_or_reused_sites(self):
        doc=synthetic_receipt()
        sites=doc['sites']
        first,last=sites[0],sites[-1]
        for sites in (sites[:2],sites[:-1],sites+[last],sites[:-1]+[last|dict(siteId=first['siteId'])],
                      sites[:-1]+[last|dict(lifecycle='stopping')],sites[:-2]+sites[-2:][::-1]):
            with self.assertRaises(ValueError):check(doc|dict(sites=sites),PIN)

    def test_rejects_missing_case_weak_transport_and_public_terminal(self):
        for i, delta in ((0,dict(status='failed')),(0,dict(publicTlsHosts=[])),
                         (0,dict(journey='diagnostic')),(0,dict(privateTlsHosts=['admin.datamancy.net'])),
                         (31,dict(terminalPrivate=False)),(31,dict(publicTlsHosts=['auth.datamancy.net']))):
            doc=synthetic_receipt()
            rows=doc['sites'][-1]['cases']
            rows[i].update(delta)
            with self.assertRaises(ValueError):check(doc,PIN)
        doc=synthetic_receipt(); truncated=copy.deepcopy(doc); truncated['sites'][1]['cases'].pop()
        with self.assertRaises(ValueError):check(truncated,PIN)


if __name__=='__main__':unittest.main()

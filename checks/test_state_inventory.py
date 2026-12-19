"""Offline contract checks, independent of any installed guest or past run."""
import json
import unittest
from unittest.mock import patch

import state_inventory as si


def product(*roots, providers=()):
    return dict(volumes=[dict(id=r) for r in roots], providers=list(providers), processes={},
                databaseAccess=[], manual=False)


class Persistence(unittest.TestCase):
    def setUp(self):
        self.plan = dict(identities=[], inputs={}, products={
            'valkey': product('valkey'), 'mariadb': product('mariadb'),
            'erpnext': product('erp-sites', 'erp-logs', 'erp-config', providers=['mariadb', 'valkey'])})

    def test_shared_store_and_missing_edges(self):
        review = si.inventory(self.plan, 'canonical')
        kinds = {r['classification'] for r in review['items'] if r['owner'] == 'erpnext'
                 and r['storage'] == 'P0SITE:/volumes/valkey'}
        self.assertEqual(kinds, {'authoritative', 'unknown-preserve'})
        self.assertTrue(any('p0_erp' in gap for gap in review['gaps']))
        self.assertEqual(self.plan['products']['erpnext']['databaseAccess'], [])
        self.plan['products']['postgres'] = product('postgres')
        search = self.plan['products']['searxng'] = product('corpus', providers=['postgres'])
        search['databaseAccess'].append(dict(volume='postgres', database='corpus', consumer='searxng',
                                             credentialFile='search.env'))
        rows = si.inventory(self.plan, 'canonical')['items']
        self.assertEqual({r['classification'] for r in rows if r['storage'].endswith('#corpus')},
                         {'authoritative', 'reconstructible'})
        self.plan['products']['erpnext']['providers'].remove('valkey')
        with self.assertRaises(ValueError):
            si.inventory(self.plan, 'canonical')

    def test_unknown_storage_and_duplicate_mount_ownership(self):
        self.plan['products']['future'] = product('new')
        review = si.inventory(self.plan, 'canonical')
        self.assertIn('Unclassified volume contents: new', review['gaps'])
        self.assertIn('No application semantics: future', review['gaps'])
        self.plan['products']['future'] = product('valkey')
        with self.assertRaises(ValueError):
            si.inventory(self.plan, 'canonical')

    def test_links_do_not_grant_recovery_credit(self):
        self.plan['products']['valkey']['processes']['init'] = dict(initializer=True, requires=[], mounts=[])
        for name in ('a', 'b', 'release'):
            self.plan['inputs'][name] = dict(owner='valkey', purpose='BOOTSTRAP', consumers=['init'],
                                            references=['hex:shared'], source='release-oci' if name == 'release' else 'site-render')
        report = dict(products={'valkey': dict(cases=[dict(status='observed')]), 'workplace': {}})
        with patch.object(si, 'projection', return_value=(self.plan, 'a' * 64)):
            si.attach(report, 'canonical')
        review = report['persistence']
        self.assertFalse(review['releaseCredit'])
        items = review['items']
        self.assertEqual([r['outputs'] for r in items if r.get('category') == 'slot'], [['a', 'b']])
        self.assertEqual({items[i]['name'] for i in report['products']['valkey']['stateItems']
                          if items[i].get('category') in ('journal', 'input')}, {'init', 'a', 'b'})
        self.assertFalse(report['products']['workplace']['stateItems'])
        journal, = [r for r in items if r.get('category') == 'journal']
        self.assertTrue({'a', 'b', 'release'} <= set(journal['dependsOn']))
        self.assertTrue(all(r['reboot'] == r['restore'] == 'unverified' for r in items))

    def test_workplace_boundaries_and_contract_coverage(self):
        release = json.loads((si.ROOT / 'release/p0-canonical-full.json').read_bytes())
        self.assertEqual({ref.split('/')[1] for ref in release['fragments']}, set(si.APPLICATIONS))
        rows = [r for r in si.inventory(self.plan, 'workplace')['items'] if r['owner'] == 'workplace']
        for key in ('accounts.json', 'actors/', 'replace.json', 'active', 'containers/', 'p0/matrix/'):
            self.assertTrue(any(key in r['storage'] and r['classification'] == 'authoritative' for r in rows))
        self.assertTrue(any(r['storage'].startswith('tmpfs:') and r['classification'] == 'disposable' for r in rows))
        self.assertTrue(all(r['initialization'] and r['missing'] and r['recovery'] and r['verify'] for r in rows))

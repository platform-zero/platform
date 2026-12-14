"""Offline fragment contracts. Nothing here submits client or lifecycle evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

import yaml

sys.path.insert(0,str(Path(__file__).resolve().parent))
from journey_registry import HERE, read
from plan import plan
from providers import FRAGMENTS, graph, check_provider


class ProviderContracts(unittest.TestCase):
    def test_fragment_state_and_legacy_assertions_stay_distinct(self):
        _, providers = graph()
        self.assertEqual(len(providers),11)
        cases = read(HERE.parent/'cases/manifest.json')['cases']
        self.assertEqual(len(cases),57)
        by_name = {c['serviceId']:c for c in cases if c['serviceId'] in providers}
        self.assertEqual(providers.keys()-by_name.keys(),{'keycloak-auth-gateway'})
        for name,row in by_name.items():
            self.assertEqual(row['surface'],'HEADLESS')
            self.assertEqual(row['variant'],'NATIVE')
            assertions = set(row['assertions'])
            self.assertTrue(assertions <= set(row['restoreAssertions']))
            self.assertTrue({'source-oracle-readback','bootstrap-not-replayed','restore-isolation'} <= set(row['restoreAssertions']))
            if name!='caddy':  # legacy HTTP-01 is not the current TLS contract
                self.assertTrue(assertions.intersection(providers[name]['checks']))
        self.assertFalse(providers['memcached']['stateVolumes'])
        self.assertEqual(providers['valkey']['stateVolumes'],['valkey'])

    def test_no_install_replay_or_wrong_state_policy(self):
        for app,info in graph()[1].items():
            fragment = yaml.safe_load((FRAGMENTS/info['ref']/'fragment.yaml').read_bytes())
            with self.subTest(app=app,change='replay'),self.assertRaises(ValueError):
                copy = deepcopy(fragment)
                copy['restore']['processes'].append('replay-bootstrap')
                check_provider(app,copy)
            with self.subTest(app=app,change='state'),self.assertRaises(ValueError):
                copy = deepcopy(fragment)
                copy.setdefault('volumes',[]).append({'id':'other'})
                check_provider(app,copy)
            if app=='mastodon-rss-publisher':
                del fragment['restore']['processOverrides']
                with self.assertRaisesRegex(ValueError,'restore disabled'):
                    check_provider(app,fragment)

    def test_dependency_closure_does_not_dispatch_parent_clients(self):
        for behavior,expected in (
                ('onlyoffice.coedit',{'mariadb','valkey','caddy'}),
                ('livekit.phone-call',{'matrix-authentication-service','synapse','postgres'}),
                ('mailserver.local-delivery',{'memcached','postgres'}),
                ('prometheus.query-window',{'keycloak-auth-gateway','caddy','valkey'})):
            result=plan('integrated-sso',[behavior])
            self.assertEqual([r['id'] for r in result['selected']],[behavior])
            contracts=result['providersNotScored']
            self.assertTrue(all(row['status']=='contract-only' for row in contracts.values()))
            for name in expected:
                self.assertEqual(contracts[name]['requiredBy'],[behavior])
            for name in ('openbao','mastodon-rss-publisher'):
                self.assertEqual(contracts[name]['requiredBy'],[])
        self.assertFalse(any(r['requiredBy'] for r in plan('live-repeat')['providersNotScored'].values()))


if __name__=='__main__':
    unittest.main()

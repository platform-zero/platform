"""Offline fragment contracts. Nothing here submits client or lifecycle evidence."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

import yaml

sys.path.insert(0,str(Path(__file__).resolve().parent))
from plan import plan
from providers import FRAGMENTS, graph, check_provider, bindings


class ProviderContracts(unittest.TestCase):
    def test_provider_contracts_are_distinct_from_client_execution(self):
        _, providers = graph()
        self.assertEqual(len(providers), 11)
        for name, row in providers.items():
            with self.subTest(provider=name):
                self.assertTrue(row['checks'])
                self.assertEqual(len(set(row['checks'])), len(row['checks']))
        self.assertIn('tls-chain-and-crl', providers['caddy']['checks'])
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
        for profile in ('integrated-sso', 'integrated-domain'):
            providers = plan(profile)['providersNotScored']
            self.assertEqual([], providers['opensearch']['requiredBy'])
            self.assertNotIn('grafana.save-dashboard', providers['mariadb']['requiredBy'])
            # No issuer or other transitive PostgreSQL user to mask a missing app edge.
            row = dict(id='grafana.probe', service='grafana', dependsOn=[])
            isolated = bindings([row], profile)
            self.assertEqual(['grafana.probe'], isolated['postgres']['requiredBy'])
            self.assertEqual('journey-contract', isolated['postgres']['attribution'])


if __name__=='__main__':
    unittest.main()

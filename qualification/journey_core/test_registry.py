"""Contract and refusal tests. No network, guest, APK or secrets required."""
from copy import deepcopy
import csv
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
from plan import diagnostic, plan, PROFILES, METADATA
from journey_registry import JOURNEYS, inventory, required_cases, validate, binding, unique
from scoped import run_web, web
from journey_routes import host
from signed_android import verify_apk
from actions import suites, command
from domain_mux import required_hosts


class RegistryTests(unittest.TestCase):
    def test_selected_graph_and_original_client_order(self):
        products, specs=inventory()
        graph=json.loads((JOURNEYS.parents[1]/'release/p0-canonical-full.json').read_bytes())
        self.assertEqual(list(products),[ref.split('/')[1] for ref in graph['fragments']])
        self.assertEqual(products.keys()-specs.keys(),METADATA.keys())
        cases=required_cases(True)
        self.assertEqual(len(set(cases)),sum(len(s['clients']) for s in specs.values()))
        self.assertEqual(cases[-1],('qbittorrent','web'))
        self.assertEqual(cases,tuple(suites(True)))
        with (JOURNEYS.parent/'docs/journey-auth-completion.csv').open() as stream:
            self.assertEqual([row['service'] for row in csv.DictReader(stream)],list(specs))
        for profile in ('small-sso','integrated-sso','integrated-domain'):
            rows=plan(profile)['selected']
            self.assertEqual([(row['service'],row['client']) for row in rows],list(cases))
            for row,case in zip(rows,cases,strict=True):
                self.assertEqual(set(row['requiredHosts']),required_hosts(case))
                self.assertTrue(row['witnesses'] and row['effects'])
                self.assertNotIn('password=',json.dumps(row))

    def test_reviewed_assertion_coverage(self):
        # A guard on declared scope, not a second registry or a claim of execution.
        # Uses the pre-rollout inventory's (service, client, entry, behavior, effects, witnesses).
        definitions=inventory()[1]
        entries=[]
        for app,client in required_cases(True):
            spec=definitions[app]
            item=spec['clients'][client]
            assertions=' '.join((item['behavior'],','.join(item['effects']),','.join(item['witnesses'])))
            entries.append((app,client,spec['entry'],assertions))
        digest=hashlib.sha256(json.dumps(entries,separators=(',',':')).encode()).hexdigest()
        self.assertEqual(digest,'7773fd6c26668109274c8cb2ed6e7b84f8ac7ce26cedbd0e8412e1fc7a646214')

    def test_direct_witnesses_preserve_shared_assertions(self):
        # Independent of ssoOnly: editing that field must not silently drop a denial.
        sso = {r['id']: r['witnesses'] for r in plan('integrated-sso')['selected']}
        direct = {r['id']: r['witnesses'] for r in plan('small-direct')['selected']}
        omitted = {
            'donetick.complete-task': {'password-403', 'separate-logout'},
            'element.encrypted-reply': {'mas-binding'},
            'homeassistant.toggle-virtual': {'fresh-issuer-prompt', 'native-session-ended'},
        }
        exclusive = {
            'crowdsec.native-decisions': ['native-decisions', 'expiry', 'removed'],
            'donetick.phone-complete': ['signed-phone-action', 'web-attribution', 'next-due',
                                        'visitor-detail-404', 'visitor-edit-404'],
            'kopia.restore': ['restored-bytes', 'isolated-repository'],
            'qbittorrent.native-tags': ['independent-session', 'unchanged-set', 'unauthorized-denied', 'revoked'],
        }
        self.assertEqual(direct.keys() - sso.keys(), exclusive.keys())
        self.assertTrue(omitted.keys() <= direct.keys() & sso.keys())
        for behavior, actual in direct.items():
            expected = exclusive.get(behavior) or [w for w in sso[behavior] if w not in omitted.get(behavior, ())]
            self.assertEqual(actual, expected, behavior)

    def test_substitute_site_not_a_release_route(self):
        for profile in ('small-sso','small-direct','integrated-sso'):
            original=plan(profile)
            alternate=plan(profile,site='isolated-test')
            self.assertNotEqual(original['planSha256'],alternate['planSha256'])
            for left,right in zip(original['selected'],alternate['selected'],strict=True):
                self.assertTrue(all(name.endswith('.journey.test') for name in right['requiredHosts']))
                self.assertEqual({**left,'requiredHosts':right['requiredHosts']},right)
        for profile in ('integrated-domain','live-repeat'):
            with self.assertRaises(ValueError):plan(profile,site='isolated-test')
        with self.assertRaises(ValueError):host('outsider','disposable')
        with self.assertRaises(ValueError):plan('small-direct',site='https://not-a-profile.invalid')

    def test_separate_preparation_and_idle_diagnostic(self):
        original=plan('integrated-sso',reads=True)['selected']
        self.assertEqual([row['prepareOnce']['roster'] for row in original],['chore-circle-lead','op-metrics'])
        self.assertEqual([row['id'] for row in original],[row['id'] for row in plan('live-repeat')['selected']])
        self.assertTrue(all(row['effects']==['read'] and row['prepareOnce']['id']!=row['id'] for row in original))
        self.assertEqual(len(plan('small-direct',reads=True)['selected']),1)
        selection=plan('installed-direct')
        self.assertEqual(selection['site'],'scoped-arpa')
        read,=selection['selected']
        self.assertEqual((read['id'],read['status'],read['route'],read['effects']),
                         ('donetick.read-assignment','requires-enrollment','private',['read']))
        self.assertNotIn('prepareOnce',read)
        self.assertNotIn('fixture',read)
        for bad in (dict(requested=['donetick.complete-once']),dict(requested=['donetick.complete-task']),
                    dict(site='disposable'),dict(route='public'),dict(requested=['prometheus.read-window'])):
            with self.assertRaises(ValueError):plan('installed-direct',**bad)
        with self.assertRaises(ValueError):plan('small-direct',['prometheus.read-window'],reads=True)
        probe='keycloak.return-after-idle'
        for profile in ('integrated-sso','small-sso'):
            row,=plan(profile,[probe])['selected']
            self.assertEqual(row['status'],'diagnostic-only')
            self.assertEqual(row['driver'],'idle.cjs')
            self.assertLess(row['idleSeconds'],row['timeout'])
            with self.assertRaisesRegex(ValueError,'multiple first-use'):
                plan(profile,[probe,'keycloak.return-to-consumer'])
        for profile in ('integrated-domain','live-repeat','small-direct'):
            with self.assertRaises(ValueError):plan(profile,[probe])
        with patch('scoped.fixture') as create:
            with self.assertRaises(ValueError):run_web(JOURNEYS/'prometheus',object(),'direct')
            create.assert_not_called()

    def test_invalid_apk_identity_never_reaches_device(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp,patch('signed_android.subprocess.check_output') as signer:
            apk=Path(tmp)/'test.apk';apk.write_bytes(b'synthetic')
            pin=hashlib.sha256(apk.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError,'digest'):verify_apk(apk,'0'*64,'a'*64,Path(tmp))
            signer.assert_not_called()
            for text in ('','Signer #1 certificate SHA-256 digest: '+'b'*64,
                         'Signer #1 certificate SHA-256 digest: '+'a'*64+'\nSigner #2 certificate SHA-256 digest: '+'b'*64):
                signer.return_value=text
                with self.assertRaisesRegex(ValueError,'signer'):verify_apk(apk,pin,'a'*64,Path(tmp))

    def test_same_driver_across_routes_and_bounded_permissions(self):
        plans={name:plan(name)['selected'] for name in PROFILES}
        for left,right in zip(plans['integrated-sso'],plans['integrated-domain'],strict=True):
            for key in ('driverSha256','id','client','witnesses','contractSha256','roster','effects'):
                self.assertEqual(left[key],right[key])
        self.assertEqual(len(plans['small-direct']),29)
        self.assertEqual([r['id'] for r in plans['live-repeat']],['donetick.read-assignment','prometheus.read-window'])
        self.assertTrue(all(r['status']=='disabled' and r['effects']==['read'] and 'fixture' not in r for r in plans['live-repeat']))
        self.assertIn('donetick.phone-complete',{r['id'] for r in plans['small-direct']})
        self.assertIn('kopia.restore',{r['id'] for r in plans['small-direct']})
        self.assertNotIn('kopia.verify-repository',{r['id'] for r in plans['small-direct']})

    def test_negative_selection(self):
        for profile,ids,route in [
            ('small-direct',['prometheus.query-window'],None),('small-direct',['searxng.search-local'],None),
            ('small-direct',['node-exporter.scrape-exporter'],None),('small-sso',['donetick.phone-complete'],None),
            ('live-repeat',['donetick.complete-once'],None),('live-repeat',['prometheus.read-window'],'public'),
            ('integrated-domain',['prometheus.query-window'],'public'),('integrated-sso',['seafile.share-revoke'],'public'),
            ('integrated-domain',['qbittorrent.manage-tags'],'public'),('unknown',[],None)]:
            with self.subTest(ids=ids,profile=profile), self.assertRaises(ValueError):plan(profile,ids,route=route)
        with self.assertRaises(ValueError):diagnostic('integrated-sso',[])
        with self.assertRaises(ValueError):diagnostic('live-repeat',['donetick.read-assignment'])
        with self.assertRaises(ValueError):diagnostic('integrated-domain',[r['id'] for r in plan('integrated-domain')['selected']])

    def test_missing_witness_bad_mode_and_duplicate_contract_rejected(self):
        products, definitions=inventory()
        for change in ('witnesses','driver','direct','env'):
            spec=deepcopy(definitions['prometheus'])
            if change=='witnesses':spec['clients']['web']['witnesses']=[]
            if change=='driver':spec['script']='../seafile/journey.cjs'
            if change=='direct':spec['direct']={}
            if change=='env':spec['settings']={'PW_SITE':'prod'}
            with self.assertRaises(ValueError):validate('prometheus',spec,products['prometheus'])
        with self.assertRaises(ValueError):unique([('x',1),('x',2)])

    def test_scoped_and_integrated_commands(self):
        for mode,profile in [('sso','small-sso'),('direct','small-direct')]:
            for row in plan(profile)['selected']:
                app,client=row['service'],row['client']
                if client not in ('web','web-importer'):continue
                case=(app,client)
                with self.subTest(case=case,mode=mode),patch('scoped.subprocess.run') as child:
                    web(JOURNEYS/app,{'PW_SITE':'private','PW_WEB_PORT':'1'},mode,importer=client=='web-importer')
                    cmd=child.call_args.args[0]
                    self.assertEqual(cmd[1],JOURNEYS/app/row['driver'])
                    self.assertEqual(child.call_args.kwargs['timeout'],row['timeout'])
                    if mode=='sso' and app!='livekit':self.assertEqual(cmd,command(case,binding(case),None,None))
        with patch('scoped.subprocess.run') as child:
            with self.assertRaises(ValueError):web(JOURNEYS/'prometheus',{},'direct')
            with self.assertRaises(ValueError):web(JOURNEYS/'donetick',{},'live-repeat')
            child.assert_not_called()


if __name__=='__main__':unittest.main()

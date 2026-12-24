"""Independent inventory expectations, without launching or contacting either VM."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assurance
from assurance import ROOT, functional, projection, read, readiness
from plan import digest, plan

# Freeze the pre-CA requirements at 0106d26. Merely comparing two consumers
# of behavior() would miss a simultaneous loss of a driver, effect or denial.
CLIENT_BASELINE = {
    'sso':'bb389f7c645008667578e205c3e752904effdd414fc29289970fae0c4ad74184',
    'direct':'52fac0e032286dec987caf75c2bcd5f1d4c93fd642b6e114f6b992768decd2c2',
}
PROVIDER_BASELINE = 'da192a935519a7471382b21b3dd9495943df08921a1c9db45f56df69629f22ae'
WORKPLACE_BASELINE = '5088c8507ee5d5f10e40a588aaacc201e0a476159705b98d38825a455f8c40cb'


class AssuranceTests(unittest.TestCase):
    def test_reviewed_coverage(self):
        refs = read(ROOT/'release/p0-canonical-full.json')['fragments']
        catalog = read(ROOT/'graph/resources/fragments/guest-auth-catalog.json')
        auth = dict(mode='sso', fragments=refs, journeys={r:'application_sso' for r in refs if 'sso' in catalog[r]})
        rows = functional(auth, True)
        counts = {kind:sum(r['client']==kind for r in rows) for kind in {r['client'] for r in rows}}
        self.assertEqual(counts, {'web':25,'stock-android':6,'web-importer':1,'provider':11,'native':15,'lifecycle':5})
        self.assertTrue(all(r['witnesses'] for r in rows))
        for prefix,baseline in [('provider.', PROVIDER_BASELINE), ('workplace.', WORKPLACE_BASELINE)]:
            witnesses = {r['id']:r['witnesses'] for r in rows if r['id'].startswith(prefix)}
            self.assertEqual(digest(witnesses), baseline, prefix+' contracts changed; review required')
        self.assertEqual([r for r in rows if not r['id'].startswith('workplace.')], functional(auth, False))

    def test_all_clients_match_qualification(self):
        refs = read(ROOT/'release/p0-canonical-full.json')['fragments']
        catalog = read(ROOT/'graph/resources/fragments/guest-auth-catalog.json')
        for mode,profile in [('direct','small-direct'),('sso','integrated-sso'),('sso','integrated-domain')]:
            journeys = {ref:'native' if mode=='direct' else 'application_sso' for ref in refs if mode in catalog[ref]}
            rows = functional(dict(mode=mode, fragments=refs, journeys=journeys), False)
            actual = [r for r in rows if r['client']!='provider']
            expected = plan(profile)['selected']
            self.assertEqual(len(actual), 29 if mode=='direct' else 32)
            required = [[r['id'],r['client'],r['effects'],r['witnesses']] for r in actual]
            self.assertEqual(digest(required), CLIENT_BASELINE[mode], profile+' requirements changed; review required')
            for case, reviewed in zip(actual, expected, strict=True):
                with self.subTest(profile=profile, case=reviewed['id']):
                    self.assertEqual(case['auth'], mode)
                    for key in ('id','client','witnesses'):
                        self.assertEqual(case[key], reviewed[key])
                    # Only the initial disposable setup and login are omitted.
                    self.assertEqual(case['effects'], reviewed['effects'][2:])

    def test_workplace_native_mapping_and_mixed_auth(self):
        refs = ['v3/mailserver/r1','v3/sogo/r2','v3/element/r2','v3/seafile/r2']
        tiers = dict(zip(refs, ['via:sogo','native','application_sso','application_sso'], strict=True))
        # Seafile is an installed provider only here. Never grant a native case from presence.
        del tiers[refs[-1]]
        rows = functional(dict(mode='sso',fragments=refs,journeys=tiers), True)
        native = {r['id'] for r in rows if r['client']=='native'}
        self.assertEqual(native, {'workplace.matrix.encrypted-reply','workplace.stalwart.mail-delivery',
                                  'workplace.sogo.schedule-contact'})
        self.assertEqual({r['id'].split('.')[0]:r['auth'] for r in rows if 'auth' in r},
                         {'sogo':'direct','mailserver':'direct','element':'sso'})

    def test_unknown_or_ambiguous_inventory_is_refused(self):
        ref = 'v3/prometheus/r3'
        auth = dict(mode='sso', fragments=[ref], journeys={ref:'keycloak_gate'})
        with self.assertRaises(ValueError):
            functional(dict(auth,mode='direct'),False)
        with patch.object(assurance, 'read', return_value={}):
            with self.assertRaisesRegex(ValueError,'unclassified provider'):
                functional(auth,False)
        with patch.object(assurance, 'native_cases',return_value=[dict(id='prometheus.sample',requires=['sample'])]*2):
            with self.assertRaisesRegex(ValueError,'duplicate assurance'):
                functional(auth,True)

    def test_compiled_projection_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp)
            (bundle/'units').mkdir()
            (bundle/'site-policy.list').write_text('')
            unit = 'p0v3-vm-prometheus'
            init = 'p0v3-vm-test-init'
            services = bundle/'services.list'
            services.write_text(f'{init}.service\n{unit}.service\n')
            (bundle/'initializers.tsv').write_text(init+'\t'+'0'*64+'\n')
            (bundle/'units'/(unit+'.container')).write_text(
                f'ExecStartPost=/usr/libexec/p0/guest-ready {unit} "http" "9090" "/-/ready"\n')
            only = dict(name=unit, readiness=['http','9090','/-/ready'])
            self.assertEqual(projection(bundle), dict(schema=1,units=[only],functional=None))
            ref = 'v3/prometheus/r3'
            auth = dict(mode='sso',fragments=[ref],journeys={ref:'keycloak_gate'})
            (bundle/'auth-plan.json').write_text(json.dumps(auth))
            (bundle/'site-policy.list').write_text('workplace-roster\n')
            (bundle/'domain.json').write_text('{}')
            out = io.StringIO()
            with patch.object(sys,'argv',['assurance.py',tmp]), contextlib.redirect_stdout(out):
                runpy.run_path(assurance.__file__,run_name='__main__')
            installed = json.loads(out.getvalue())
            self.assertEqual(installed['units'],[only,dict(name='p0-domain-edge',readiness=[])])
            self.assertEqual(installed['functional'], functional(auth,True))
            for bad in ([unit+'.service'],[init+'.service',unit+'.service',unit+'.service'],
                        [init+'.service','../unsafe.service'], [init+'.service',unit]):
                services.write_text('\n'.join(bad)+'\n')
                with self.assertRaises(ValueError):
                    projection(bundle)

    def test_search_profiles_never_substitute_for_each_other(self):
        ref='v3/searxng/r1'
        auth=dict(mode='sso',fragments=[ref],journeys={ref:'keycloak_gate'})
        with tempfile.TemporaryDirectory() as tmp:
            bundle=Path(tmp)
            settings=bundle/'site-templates/searxng-settings.yml'
            realm=bundle/'site-search-templates/identity-realm.json'
            for path in (settings,realm):path.parent.mkdir()
            def ids(workplace=False,corpus=False):
                initializers={'p0v3-vm-corpus-db-init'} if corpus else set()
                rows=assurance.search_rows(bundle,functional(auth,workplace),initializers)
                return [row['id'] for row in rows if 'searxng.' in row['id']]
            settings.write_text('    engine: p0_corpus\n')
            self.assertEqual(ids(True,True),['searxng.search-local'])
            with self.assertRaises(ValueError):ids()
            settings.write_text('# P0 search: upstream-web-v2\n')
            with self.assertRaises(ValueError):ids(corpus=True)
            clients=[]
            for name in ('native','research','parked'):
                clients.append(dict(clientId='p0-search-'+name,enabled=True,serviceAccountsEnabled=name!='native'))
                realm.write_text(json.dumps(dict(clients=clients)))
                if name=='native':self.assertEqual(ids(),[])
                if name=='research':
                    with self.assertRaises(ValueError):ids()
            for roster in (False,True):self.assertEqual(ids(roster),['workplace.searxng.real-search'])
            settings.write_text('# P0 search: upstream-web-v2\n    engine: p0_corpus\n')
            with self.assertRaises(ValueError):ids(corpus=True)

    def test_quadlet_readiness(self):
        prefix = 'ExecStartPost=/usr/libexec/p0/guest-ready p0v3-vm-x '
        line = prefix + r'"exec" "/bin/sh" "-ec" "echo \"$$name\" %%s\\n"'
        self.assertEqual(readiness(line, 'p0v3-vm-x'), ['exec','/bin/sh','-ec',r'echo "$name" %s\n'])
        self.assertEqual(readiness(line, 'p0v3-vm-y'), [])
        for bad in (line+'\n'+line, prefix+'"exec"', prefix+'"host" "bad"', line+' raw',
                    prefix+'"exec" 1', prefix+'"http" "0" "/"', prefix+'"http" "80"',
                    prefix+'"http" "8080" "//host?a=1"', prefix+'"http" "65536" "/"'):
            with self.assertRaises(ValueError):
                readiness(bad, 'p0v3-vm-x')

    def test_direct_subset(self):
        ref = 'v3/donetick/r3'
        auth = dict(mode='direct', fragments=[ref], journeys={ref:'native'})
        rows = functional(auth, False)
        self.assertEqual([r['id'] for r in rows], ['donetick.complete-task','donetick.phone-complete'])
        self.assertNotIn('password-403',rows[0]['witnesses'])
        native = [r['id'] for r in functional(auth, True) if r['client']=='native']
        self.assertEqual(native, ['workplace.donetick.complete-task'])
        with tempfile.TemporaryDirectory() as tmp:
            bundle=Path(tmp)
            (bundle/'units').mkdir()
            (bundle/'initializers.tsv').touch()
            names=['p0v3-vm-'+s for s in ('donetick','postgres','caddy')]
            (bundle/'services.list').write_text(''.join(n+'.service\n' for n in names))
            for name in names:(bundle/'units'/(name+'.container')).touch()
            (bundle/'auth-plan.json').write_text(json.dumps(auth))
            (bundle/'site-policy.list').write_text('chore-native-roster\n')
            self.assertEqual(projection(bundle)['functional'],rows+[
                dict(id='donetick.read-assignment',client='restricted-read',auth='direct',effects=['read'],
                     witnesses=['exact-title','assignee','daily-due'])])
            (bundle/'domain.json').write_text('{}')
            self.assertEqual(projection(bundle)['functional'],rows)
            (bundle/'domain.json').unlink()
            (bundle/'site-policy.list').write_text('chore-roster\n')
            self.assertEqual(projection(bundle)['functional'],rows)
        for invalid in ([], [ref,ref], ['v3/unknown/r1'], ['v3/prometheus/r3']):
            with self.assertRaises(ValueError):
                functional(dict(auth, fragments=invalid), False)

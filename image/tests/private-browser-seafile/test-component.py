"""Public bundle/negative controls. No engine, namespace, actor, browser or service."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import admission as a
from state import verified_credentials

B=Path(sys.argv.pop(1))


class Controls(unittest.TestCase):
    def test_actual_required_native_closure(self):
        a.public_tree(B)
        units=[a.unit(B,n) for n in a.ORDER]
        self.assertEqual(sum('ExecCondition' in c for c in units),8)
        self.assertEqual(len({c['Image'][0] for c in units}),9)
        self.assertEqual({c['ContainerName'][0] for c in units if 'ExecCondition' in c},
            {a.PREFIX+n for n in ('postgres-init','mail-init','identity-db-init','identity-realm-init','identity-db-finalize',
            'mariadb-init','seafile-schema-init','seafile-users-init')})
        self.assertTrue(all('ExecStartPost' in c for c in units))
        bindings={k for c in units for k in c.get('EnvironmentFile',[]) if k.startswith('/var/lib/p0/')}
        self.assertIn('/var/lib/p0/inputs/auth-gateway.env',bindings)

    def test_actual_archives_match_configs_without_extraction(self):
        ids=dict(r.split('\t') for r in (B/'images.tsv').read_text().splitlines());cost=0
        for n in sorted(a.IM):
            f=B/'images'/(n+'.oci');layers,vfs=a.archive(f,ids[f.name],full=False);cost+=vfs
            self.assertTrue(layers)
            with self.assertRaises(a.Refusal):a.archive(f,'0'*64,full=False)
        self.assertTrue(27*a.GIB<cost<28*a.GIB)

    def test_v4_only_files_route_and_private_actors(self):
        v4=B/'site-seafile-templates';base=B/'site-templates';c=(v4/'caddy.json').read_text();ref=(base/'caddy.json').read_text()
        self.assertEqual(c.count('|files-web'),1);self.assertEqual(c.replace('|files-web',''),ref)
        routes=json.loads(c)['apps']['http']['servers']['srv0']['routes'];route,=[r for r in routes if 'files-web' in json.dumps(r) and '|files-web' in json.dumps(r)]
        self.assertEqual(route['match'],[{'host':['files.p0.home.arpa']}])
        realm=json.loads((v4/'identity-realm.json').read_text());self.assertIs(realm['verifyEmail'],True)
        self.assertEqual([u['groups'] for u in realm['users']],[['/operators','/users'],['/files-web'],['/files-web']])
        self.assertTrue(all(not u['emailVerified'] and u['credentials'][0]['temporary'] for u in realm['users']))
        edge,=[r for r in realm['clients'] if r['clientId']=='p0v3-edge'];self.assertFalse(edge['publicClient'] or edge['directAccessGrantsEnabled'])
        self.assertEqual(edge['redirectUris'],['https://keycloak-auth.p0.home.arpa/oauth2/callback'])
        self.assertIn('OAUTH2_PROXY_CODE_CHALLENGE_METHOD=S256',(base/'auth-gateway.env').read_text().splitlines())
        self.assertEqual(set(json.loads((v4/'mail-users.json').read_bytes())),{'mailbox','sender','filereader','fileoutsider'})

    def test_recovery_refuses_unverified_pending_extra_or_changed_credentials(self):
        rows=[[str(i),'u'+str(i),str(i)+'@fixture.invalid',True,True,0,[['otp','1'*64],['password','2'*64]]] for i in range(3)]
        p={'actors':{r:{'subject':s,'login':u,'email':e} for r,(s,u,e,*_) in zip(('owner','reader','outsider'),rows)}}
        def pin(rows):return verified_credentials('\n'.join(json.dumps(r) for r in rows).encode(),p)
        orig=pin(rows)
        for k,v in [(0,'another'),(1,'different'),(3,False),(4,False),(5,1),(6,[['password','2'*64]])]:
            bad=copy.deepcopy(rows);bad[-1][k]=v
            with self.assertRaises(a.Refusal):pin(bad)
        bad=copy.deepcopy(rows);bad[1][6][0][1]='3'*64;self.assertNotEqual(pin(bad),orig)
        with self.assertRaises(a.Refusal):pin(rows[:2])

    def test_refuse_live_without_explicit_slot_or_existing_work(self):
        cmd=['/usr/bin/python3','-IB',str(Path(__file__).with_name('component.py'))]
        work=B.parent/'seafile-component-refusal-control';self.assertFalse(work.exists())
        result=subprocess.run(cmd+['fresh','0'*40,str(B),str(B),str(work)],capture_output=True)
        self.assertNotEqual(result.returncode,0);self.assertIn(b'arguments operation',result.stderr);self.assertFalse(work.exists())


if __name__=='__main__':unittest.main()

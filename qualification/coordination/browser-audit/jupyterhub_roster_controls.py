"""Apply the proposed fresh-site overlay ONLY to disposable public source copies."""
import ast
import asyncio
import contextlib
import json
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PATCH = HERE / 'proposals/jupyterhub-roster.patch'
ROLES = ('alice', 'bob', 'outsider')


class HubRoster(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.tree = Path(tmp.name)
        for row in subprocess.check_output(['git', 'apply', '--numstat', PATCH], cwd=ROOT, text=True).splitlines():
            f = Path(row.split('\t')[2]); assert not f.is_absolute() and '..' not in f.parts
            if (ROOT/f).exists():
                (cls.tree/f.parent).mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT/f, cls.tree/f)
        subprocess.run(['git', 'apply', '--check', PATCH], cwd=cls.tree, check=True)
        subprocess.run(['git', 'apply', PATCH], cwd=cls.tree, check=True)
        for script in cls.tree.rglob('*.sh'):
            subprocess.run(['bash', '-n', script], check=True)
        # Only the proposed authentication functions; no Hub/worker/OS identity APIs.
        cls.auth = runpy.run_path(str(cls.tree/'runtime/compat/resources/hub-roster-auth.py'),
                                  init_globals={'Authenticator': object})

    def setUp(self):
        self.people = {r: {'sub': f'00000000-0000-4000-8000-{i:012x}', 'password': str(i)*64}
                       for i,r in enumerate(ROLES, 1)}
        self.settings = {'passwords': {}, 'servers': {'alice': {}, 'bob': {}}}
        self.c = NS(Authenticator=NS(allow_all=False, allow_existing_users=False, admin_users=set()),
                    JupyterHub=NS(authenticator_class='Closed', admin_access=False), Spawner=NS())

    def test_default_stays_closed_and_scoped_auth_binds_two_independent_factors(self):
        configure = self.auth['configure_people']; configure(self.c,self.settings)
        self.assertEqual(self.c.JupyterHub.authenticator_class,'Closed')
        configure(self.c,dict(self.settings,hubPeople=self.people,edgeProof='e'*64)); auth = self.c.JupyterHub.authenticator_class()
        self.assertEqual(self.c.Authenticator.allowed_users,set(ROLES)); self.assertFalse(self.c.JupyterHub.admin_access)
        self.assertFalse(self.c.Authenticator.allow_all or self.c.Authenticator.allow_existing_users or self.c.Authenticator.admin_users)
        self.assertFalse(self.c.JupyterHub.redirect_to_server); self.assertEqual(self.c.JupyterHub.default_url,'/hub/home')
        self.assertTrue(self.c.Spawner.options_form); self.assertNotIn('outsider', self.settings['servers'])
        def login(u, subjects, password, groups=('notebooks-web',), proof='e'*64):
            h = NS(request=NS(headers=NS(get_list={'X-Webservices-SSO-Subject': subjects, 'Remote-Groups': list(groups),
                                                    'X-Trusted-Proxy-Secret': [proof] if proof else []}.__getitem__)))
            return asyncio.run(auth.authenticate(h,{'username':u,'password':password}))
        for role in ROLES:
            s = self.people[role]; self.assertEqual(login(role,[s['sub']],s['password']),role)
            for other in ROLES:
                if other != role:
                    self.assertIsNone(login(role,[self.people[other]['sub']],s['password']))
                    self.assertIsNone(login(role,[s['sub']],self.people[other]['password']))
            for subjects in ([],[s['sub'],s['sub']]): self.assertIsNone(login(role,subjects,s['password']))
            self.assertIsNone(login('admin',[s['sub']],s['password']))
            self.assertIsNone(login(role,[s['sub']],s['password'],proof=None))
            self.assertIsNone(login(role,[s['sub']],s['password'],proof=s['password']))
            self.assertIsNone(login(role,[s['sub']],s['password'],groups=('operators',)))

    def test_roster_cannot_add_slot_admin_or_reuse_identity(self):
        for settings in (dict(self.settings,hubPeople=self.people,servers={r:{} for r in ROLES}),
                         dict(self.settings,hubPeople=dict(self.people,admin=self.people['alice'])),
                         dict(self.settings,hubPeople=dict(self.people,outsider=self.people['alice'])),
                         dict(self.settings,hubPeople=self.people,passwords={'admin':'unused'})):
            with self.assertRaises(ValueError): self.auth['configure_people'](self.c,dict(settings,edgeProof='e'*64))

    def test_selected_worker_mounts_and_stock_spawner_entry(self):
        spec=json.loads((ROOT/'graph/resources/fragments/v3/jupyterhub/r1/fragment.yaml').read_text())
        for role in ('alice','bob'):
            worker, = [p for p in spec['processes'] if p['id']==role]
            self.assertEqual(worker['volumes'],[{'volume':role,'target':'/home/jovyan'}])
        self.assertNotIn('outsider',[p['id'] for p in spec['processes']])
        # Evaluate only the unmodified pure slot lookup, not Hub imports/startup.
        tree=ast.parse((ROOT/'runtime/compat/resources/hub-config.py').read_text())
        cls, = [c for c in tree.body if isinstance(c,ast.ClassDef) and c.name=='FixedContainerSpawner']
        entry, = [f for f in cls.body if isinstance(f,ast.FunctionDef) and f.name=='entry']
        env={'HTTPError': ValueError}; exec(compile(ast.Module(body=[entry],type_ignores=[]),'slot-lookup','exec'),env)
        slots={r: object() for r in ('alice','bob')}
        for r in ROLES:
            sp=NS(name='',user=NS(name=r),assignments=slots)
            if r in slots: self.assertIs(env['entry'](sp),slots[r])
            else:
                with self.assertRaisesRegex(ValueError,'403.*No allocated notebook'): env['entry'](sp)
            sp.name='named'
            with self.assertRaisesRegex(ValueError,'403.*No allocated notebook'): env['entry'](sp)

    def test_policy_opt_in_no_inferred_roster_no_replacement(self):
        # Host encoder and guest's pure policy parser only. No root, site enroll or render.
        parser=(self.tree/'image/guest/site-commission.sh').read_text().split('validate() {',1)[1].split('\nhas_site_history()',1)[0]
        parse = "set -euo pipefail; export LC_ALL=C; fail(){ exit 2; }; declare -A people; validate() {" + parser + '\nvalidate "$1"; printf %s "$hub_roster"'
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp); n=d/'notice'; n.write_text('Synthetic parser input, not acceptance.\n')
            def encode(name,owner,*opts):
                return subprocess.run([sys.executable,'-IB',self.tree/'image/commission-policy.py','--owner-login',owner,
                    '--owner-email',owner+'@p0.invalid','--planka-notice',n,*opts,d/name], capture_output=True).returncode
            def decision(f): return subprocess.run(['bash','-c',parse,'parser',d/f],capture_output=True)
            self.assertEqual(encode('base','labowner','--private-owner-mail'),0)
            self.assertEqual(decision('base').stdout,b'off')
            self.assertNotEqual(encode('missing','labowner','--hub-roster'),0)
            self.assertNotEqual(encode('collides','alice','--private-owner-mail','--hub-roster'),0)
            self.assertEqual(encode('opt','labowner','--private-owner-mail','--hub-roster'),0)
            self.assertEqual(decision('opt').stdout,b'enrolled'); self.assertIn('qbittorrent=not-accepted',(d/'opt').read_text())
            self.assertNotEqual(encode('base','labowner','--private-owner-mail','--hub-roster'),0)
            self.assertEqual(decision('base').stdout,b'off')
            (d/'bad').write_text((d/'opt').read_text().replace('hub-roster=disposable-fixed-two-plus-unallocated','hub-roster=admin'))
            self.assertNotEqual(decision('bad').returncode,0)
            record=(d/'opt').read_text(); self.assertTrue(record.startswith('P0-COMMISSION-HUB1\n'))
            for extra in ('wiki-member-a=other','hub-anything=yes','P0-COMMISSION-V4'):
                (d/'bad').write_text(record + extra + '\n'); self.assertNotEqual(decision('bad').returncode,0)
            (d/'bad').write_text(record.replace('HUB1','HUB2')); self.assertNotEqual(decision('bad').returncode,0)

    def test_verification_custody_is_install_only_and_one_use(self):
        delivery=runpy.run_path(str(ROOT/'qualification/runners/guest_jupyterhub_mail.py'))['first_delivery']
        mail=Mock(); sub=self.people['bob']['sub']
        with self.assertRaises(ValueError), delivery(mail,'restore','bob',sub,None,None,None): pass
        mail._inbox.assert_not_called(); mail._inbox.return_value=contextlib.nullcontext(object())
        mail._await_link.return_value='inert';
        with delivery(mail,'install','bob',sub,None,None,None) as take:
            self.assertEqual(take(),'inert')
            with self.assertRaises(ValueError): take()
        mail._inbox.assert_called_once_with(None,None,None,'bob@p0.home.arpa');mail._await_link.assert_called_once()


if __name__=='__main__': unittest.main()

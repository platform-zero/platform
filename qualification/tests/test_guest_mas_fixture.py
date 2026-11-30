"""Synthetic in-memory bindings; no mail, network, issuer or private files."""
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import runpy
import unittest

mod = runpy.run_path(str(Path(__file__).resolve().parents[1]/'runners/guest_mas_fixture.py'))
sha = lambda b: hashlib.sha256(b).hexdigest()


class MasFixture(unittest.TestCase):
    def setUp(self):
        names = ['exampleowner','personone','persontwo','personthree']
        self.policy = ('P0-COMMISSION-MAS1\nowner-login=exampleowner\nowner-email=exampleowner@p0.invalid\n'
            'qbittorrent=not-accepted\nowner-mail=private-delivery\nmas-member-a=personone\n'
            'mas-member-b=persontwo\nmas-nonmember=personthree\nExample notice.\n').encode()
        self.realm = dict(realm='p0v3',verifyEmail=True,registrationAllowed=False,
            otpPolicyAlgorithm='HmacSHA256',otpPolicyPeriod=30,otpPolicyDigits=6,users=[
            dict(id='00000000-0000-4000-8000-'+str(i)*12,username=n,email=n+'@p0.home.arpa',
                enabled=True,emailVerified=False,groups=[],requiredActions=['UPDATE_PASSWORD','CONFIGURE_TOTP'],
                credentials=[dict(type='password',temporary=True,value=str(i)*64)]) for i,n in enumerate(names)])

    def project(self, policy=None, pin=None):
        raw = json.dumps(self.realm).encode()
        return mod['actors'](policy or self.policy,sha(policy or self.policy),raw,pin or sha(raw))

    def test_two_permitted_plus_distinct_upstream_only_not_setup_owner(self):
        r=self.project()
        self.assertEqual({x['login'] for x in r.values()},{'personone','persontwo','personthree'})
        self.assertTrue(all(set(x)=={'sub','email','login'} for x in r.values()))
        for policy in (self.policy.replace(b'MAS1',b'V5'), self.policy+b'wiki-member-a=personone\n', self.policy.replace(b'persontwo',b'personthree')):
            with self.assertRaises(ValueError): self.project(policy)
        with self.assertRaises(ValueError): self.project(pin='0'*64)

    def test_no_admin_verified_stub_or_shared_identity(self):
        for k,v in [('emailVerified',True),('groups',['users']),('clientRoles',{'account':['manage-account']}),
                    ('id',self.realm['users'][1]['id']),('requiredActions',[])]:
            row=self.realm['users'][2];before=row.copy();row[k]=v
            with self.subTest(k=k),self.assertRaises(ValueError): self.project()
            row.clear();row.update(before)

    def test_enrollment_requires_native_original_and_every_role_bound_intent(self):
        actor=self.project()['nonmember']; pin=sha(self.policy); row=[actor['sub'],actor['login'],actor['email'],True,True,0,1,1]
        def claim(name): return f'mas-first-use-v1\n{pin}\n{name.removesuffix(".intent")}\n'.encode()
        verify=lambda r, read: mod['first_use_pin'](read,pin,'nonmember',actor,r,'9'*64)
        self.assertEqual(len(verify(row,claim)),64)
        for r in ([*row[:4],False,*row[5:]], [*row[:5],1,1,1], [*row[:7],0], [self.project()['member-a']['sub'],*row[1:]]):
            with self.assertRaises(ValueError): verify(r,claim)
        with self.assertRaises(ValueError): verify(row,lambda n:claim(n.replace('nonmember','member-b')))

    def test_only_one_redeem_in_own_install_mailbox(self):
        actors=self.project();expected=actors['nonmember'];calls=[]
        class MockReader:
            @staticmethod
            @contextmanager
            def _inbox(_ca,_leaf,_unused,box):
                self.assertEqual(box,expected['email']);calls.append('open');yield 'empty-original-box'
            @staticmethod
            def _await_link(box,t,parse):
                self.assertEqual(box,'empty-original-box');return parse(None)
            @staticmethod
            def _verification_link(msg,sub,email,client):
                self.assertEqual((sub,email,client),(expected['sub'],expected['email'],'matrix-mas'));calls.append('bound')
        args=(actors,'nonmember',b'example',sha(b'example'),'0'*64,None)
        with mod['first_mail'](MockReader,'install',*args) as link:
            link()
            with self.assertRaises(ValueError):link()
        with self.assertRaises(ValueError),mod['first_mail'](MockReader,'restore',*args): pass
        self.assertEqual(calls,['open','bound'])


if __name__ == '__main__':unittest.main()

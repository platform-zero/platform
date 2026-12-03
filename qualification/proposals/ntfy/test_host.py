"""Run only in a disposable, fully patched source copy and isolated netns."""
from contextlib import contextmanager, nullcontext
import copy
import json
import os
from pathlib import Path
import runpy
import shutil
from model_db import rpc
import subprocess as sp
import sys
import tempfile
from types import SimpleNamespace
import unittest
import zlib

import guest_ntfy_host as h

HERE=Path(__file__).resolve().parent; NODE=HERE/'control_driver.cjs'; x=json.loads(sp.check_output(['node',NODE,'fixture']))
SID,POL,*_=json.loads((Path(os.environ['CONTROL_STAGED'])/'seal').read_bytes())['binding'];  route=h.sha(x['route'].encode())


class ExternalModel(h.External):
    # Replace physical relay, Chromium, TLS/issuer/mail observations. Retain
    # real host grant loop, first-use JS witness, nativeSubmit and page journey.
    def __init__(self):
        self.calls=[]; self.claim={'email_verified':True}; self.trust=object()
        self.id=SimpleNamespace(**runpy.run_path(str(HERE/'guest_keycloak_browser.py')))
        def get(trust,url,bearer=None):
            assert trust is self.trust and url==self.id.USERINFO
            if bearer is None:return 401,b'{}'
            role=next(r for r in h.ROLES if bearer=='control-principal-'+r)
            actors=json.loads((Path(os.environ['CONTROL_STAGED'])/'seal').read_bytes())['actors']
            actor=actors[h.NATIVE[h.ROLES.index(role)]]
            return 200,h.raw({'sub':actor['subject'],'preferred_username':actor['login'],'email':actor['email'],**self.claim})
        self.id.native_get=get
    def admitted(self,p):return nullcontext()
    def mailbox(self,p,role):self.calls.append('mailbox');return nullcontext(role)
    def link(self,role,actor):
        assert role in h.ROLES and actor['login']==h.LOGINS[h.ROLES.index(role)]
        return 'https://auth.p0.home.arpa/realms/p0v3/login-actions/action-token?client_id=p0v3-edge&key=a.b.c&tab_id=tab&client_data=fixture'
    def otp(self,seed,new=False):return '000000'
    @contextmanager
    def driver(self,mode):
        self.calls.append(mode);identity=runpy.run_path(str(HERE/'guest_keycloak_browser.py'))
        with sp.Popen(['node',NODE,mode],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.DEVNULL) as proc:
            try:
                yield identity['BrowserPipe'](proc);proc.stdin.close();assert proc.wait(timeout=4)==0 and not proc.stdout.read(1)
            finally:
                if proc.poll() is None:proc.kill()


def packet(phase,root):
    model=root.parent/'native-model';os.environ['CONTROL_MODEL']=str(model)
    if phase=='install':shutil.copytree(os.environ['CONTROL_STAGED'],model)
    if phase=='restore':
        shutil.copytree(model/'source',model/'cold');assert all((model/'source'/k).read_bytes()==(model/'cold'/k).read_bytes() for k in ('auth.db','cache.db'))
    seal=json.loads((model/'seal').read_bytes());first=phase=='install';ca=x['ca'];p={'phase':'first-use' if first else phase,'site':SID,'policy':POL,'seal':h.sha(h.raw(seal)),'publisherPin':seal['publisher'],'pair':x['route'],
       'actors':{},'pins':{},'ca':{'caddy':ca,'identity':ca},'endpoints':{},'cache':[]}
    for i,k in enumerate(h.HOSTS):p['endpoints'][k]={'authority':'caddy' if i else 'identity','caSha256':h.sha(ca.encode()),'leafDerSha256':x['leaf']}
    for role,login,native in zip(h.ROLES,h.LOGINS,h.NATIVE):p['actors'][role]=seal['actors'][native];p['pins'][native]=seal['tokens'][native]
    if first:
        p.update(mail={'ca':ca,'leaf':'e'*64},grants={role:{'token':(model/h.NATIVE[i]).read_text(),'issuer':str(1+i)*64,'mailbox':str(3+i)*64} for i,role in enumerate(h.ROLES)},publisher=(model/'install-service').read_text());(model/'install-service').unlink()
    else:
        p['cache']=rpc(model,phase,'rows',{})
    return p


class Test(unittest.TestCase):
    def test_bounded_reader_failure_cannot_become_a_grant_or_resume(self):
        with tempfile.TemporaryDirectory() as wd:
            root=Path(wd); sidecar=root/'install.failure-stage'
            def deliver(msg):
                return h.receive(SimpleNamespace(receive=lambda **_:msg),root,'install')
            for msg in ({'failureStage':'ntfy-subscriber-poll\nprivate'}, {'failureStage':[]},
                        {'failureStage':'ntfy-subscriber-poll','value':'private'}):
                with self.assertRaisesRegex(ValueError,'ntfy-host-refused'):deliver(msg)
                self.assertFalse(sidecar.exists())
            with self.assertRaisesRegex(ValueError,'ntfy-host-refused'):deliver({'failureStage':'ntfy-subscriber-poll'})
            self.assertEqual(h.read(sidecar),b'ntfy-subscriber-poll\n')
            with self.assertRaises(FileExistsError):deliver({'failureStage':'ntfy-original-publish'})
            self.assertEqual(h.read(sidecar),b'ntfy-subscriber-poll\n')

    def test_missing_or_false_console_verification_is_not_an_issuer_receipt(self):
        for claim in ({},{'email_verified':False},{'email_verified':'true'}):
            with self.subTest(claim=claim),tempfile.TemporaryDirectory() as wd:
                root=Path(wd)/'ntfy';ext=ExternalModel();ext.claim=claim
                with self.assertRaisesRegex(ValueError,'ntfy-host-refused'):
                    h.worker(ext,'install',root,POL,route,h.sha(b'install'),None,zlib.compress(h.raw(packet('install',root))))
                self.assertFalse((root/'install-subscriber.issuer').exists());self.assertFalse((root/'install.result').exists())
                self.assertNotIn('journey',ext.calls)

    def test_phases(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as wd:
            root=Path(wd)/'ntfy';ext=ExternalModel();original=None
            for phase in h.PHASES:
                p=packet(phase,root);outer=h.sha(phase.encode());before=tuple(ext.calls)
                volume=root.parent/'native-model'/('cold' if phase=='restore' else 'source')
                hashes=lambda:[h.sha((volume/name).read_bytes()) for name in ('auth.db','cache.db')]
                if phase!='install':
                    old=hashes();changed_id=[['Replacement1',*p['cache'][0][1:]]]
                    for bad in (p|{'publisher':'0'*64},p|{'seal':'f'*64},p|{'cache':[]},p|{'cache':changed_id},p|{'pair':'[]'}):
                        with self.assertRaises(ValueError):h.worker(ext,phase,root,POL,route,outer,original,zlib.compress(h.raw(bad)))
                    with self.assertRaises(ValueError):h.worker(ext,phase,root,POL,route,outer,'f'*64,zlib.compress(h.raw(p)))
                    self.assertFalse((root/(phase+'.intent')).exists());self.assertEqual(old,hashes());self.assertEqual(tuple(ext.calls),before)
                changed=copy.deepcopy(p);changed['actors']['nonsubscriber']=p['actors']['subscriber']
                with self.assertRaises(ValueError):h.parse(zlib.compress(h.raw(changed)),phase,POL,route)
                pin=h.worker(ext,phase,root,POL,route,outer,original,zlib.compress(h.raw(p)))
                if original:self.assertEqual(original,pin);self.assertEqual(old,hashes())
                original=pin
            self.assertEqual(ext.calls.count('identity'),6);self.assertEqual(ext.calls.count('journey'),3);self.assertEqual(ext.calls.count('mailbox'),2)
            self.assertEqual(h.sha(h.read(root/'reader/source-oracle.json')),original)
            # Check the separate host verifier, not the JS writer or its own
            # validation. Substituting the intent alone must defeat readback.
            journal=root/'reader/ntfy-publish.intent'; saved=h.read(journal); fields=json.loads(saved)
            changes=[json.dumps(fields|{key:value},separators=(',',':')).encode('ascii') for key,value in (
                ('bodySha256','f'*64),('installIntentSha256','f'*64),('rosterSha256','f'*64),
                ('topic','unrelated'),('phase','restore'),('operation','POST_AGAIN'),('schemaVersion',True))]
            changes.extend((saved+b'\n', saved.replace(b'"operation":"POST_ONCE",',b'"operation":"POST_ONCE","operation":"POST_ONCE",')))
            for changed in changes:
                journal.write_bytes(changed)
                with self.assertRaisesRegex(ValueError,'^ntfy-host-refused$'):h.checks(root,'restore',outer)
            journal.unlink()
            with self.assertRaises(FileNotFoundError):h.checks(root,'restore',outer)
            h.save(journal,saved)
            self.assertEqual(h.checks(root,'restore',outer),original)


if __name__=='__main__':unittest.main()

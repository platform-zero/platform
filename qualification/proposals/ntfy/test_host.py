"""Run only in a disposable, fully patched source copy and isolated netns."""
from contextlib import contextmanager, nullcontext
import copy
import json
import os
from pathlib import Path
import runpy
import subprocess as sp
import sys
import tempfile
import unittest
import zlib

import guest_ntfy_host as h

HERE=Path(__file__).resolve().parent; NODE=HERE/'control_driver.cjs'; x=json.loads(sp.check_output(['node',NODE,'fixture']))
POL='a'*64; SID='00000000-0000-4000-8000-000000000009'; route=h.sha(x['route'].encode())


class ExternalModel(h.External):
    # Replace physical relay, Chromium, TLS/issuer/mail observations. Retain
    # real host grant loop, first-use JS witness, nativeSubmit and page journey.
    def __init__(self): self.calls=[]
    def admitted(self,p):return nullcontext()
    def mailbox(self,p,role):self.calls.append('mailbox');return nullcontext(role)
    def link(self,role,actor):
        assert role in h.ROLES and actor['login']==h.LOGINS[h.ROLES.index(role)]
        return 'https://auth.p0.home.arpa/realms/p0v3/login-actions/action-token?client_id=p0v3-edge&key=a.b.c&tab_id=tab'
    def otp(self,seed,new=False):return '000000'
    def userinfo(self,a,bearer):unittest.TestCase().assertEqual(bearer,'control-principal-'+h.ROLES[h.LOGINS.index(a['login'])])
    @contextmanager
    def driver(self,mode):
        self.calls.append(mode);identity=runpy.run_path(str(HERE/'guest_keycloak_browser.py'))
        with sp.Popen(['node',NODE,mode],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.DEVNULL) as proc:
            try:
                yield identity['BrowserPipe'](proc);proc.stdin.close();assert proc.wait(timeout=4)==0 and not proc.stdout.read(1)
            finally:
                if proc.poll() is None:proc.kill()


def packet(phase,root):
    first=phase=='install';ca=x['ca'];p={'phase':'first-use' if first else phase,'site':SID,'policy':POL,'seal':'1'*64,'publisherPin':h.sha(b'0'*64),'pair':x['route'],
       'actors':{},'pins':{},'ca':{'caddy':ca,'identity':ca},'endpoints':{},'cache':[]}
    for i,k in enumerate(h.HOSTS):p['endpoints'][k]={'authority':'caddy' if i else 'identity','caSha256':h.sha(ca.encode()),'leafDerSha256':x['leaf']}
    for role,login,native in zip(h.ROLES,h.LOGINS,h.NATIVE):p['actors'][role]=dict(login=login,email=login+'@p0.home.arpa',subject=x['sub'][role]);p['pins'][native]=h.sha(x['grants'][role].encode())
    if first:
        p.update(mail={'ca':ca,'leaf':'e'*64},grants={role:{'token':x['grants'][role],'issuer':str(1+i)*64,'mailbox':str(3+i)*64} for i,role in enumerate(h.ROLES)},publisher='0'*64)
    else:
        e=json.loads(h.read(root/'reader/source-oracle.json'))['original'];p['cache']=[[e[k] for k in ('id','event','topic','message','time','expires')]+[1]]
    return p


class Test(unittest.TestCase):
    def test_phases(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as wd:
            root=Path(wd)/'ntfy';ext=ExternalModel();original=None
            for phase in h.PHASES:
                p=packet(phase,root);outer=h.sha(phase.encode());before=tuple(ext.calls)
                if phase!='install':
                    for bad in (p|{'publisher':'0'*64},p|{'seal':'f'*64},p|{'cache':[]},p|{'pair':'[]'}):
                        with self.assertRaises(ValueError):h.worker(ext,phase,root,POL,route,outer,original,zlib.compress(h.raw(bad)))
                    self.assertEqual(tuple(ext.calls),before)
                changed=copy.deepcopy(p);changed['actors']['nonsubscriber']=p['actors']['subscriber']
                with self.assertRaises(ValueError):h.parse(zlib.compress(h.raw(changed)),phase,POL,route)
                pin=h.worker(ext,phase,root,POL,route,outer,original,zlib.compress(h.raw(p)))
                if original:self.assertEqual(original,pin)
                original=pin
            self.assertEqual(ext.calls.count('identity'),6);self.assertEqual(ext.calls.count('journey'),3);self.assertEqual(ext.calls.count('mailbox'),2)
            self.assertEqual(h.sha(h.read(root/'reader/source-oracle.json')),original)


if __name__=='__main__':unittest.main()

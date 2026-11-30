#!/usr/bin/python3
"""Source-only composition control. All proposal pieces applied together. Never execute a VM/browser/product.
Actual qualified-runner dispatch, adapter, Case/cycle, worker, admitted CJS driver, intercepted
per-hop/WS policy and original-oracle readers. Double only release/kernel/device, human, mail,
TLS and Playwright I/O. Transient messages/records are test-model internals, never appliance evidence.
"""
import base64
from contextlib import contextmanager, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]; PATCHES=ROOT/'qualification/coordination/browser-audit/homeassistant-proposals'
KEY='homeassistant--workflow--web--browser'; UUID='00000000-0000-4000-8000-00000000000'; SUB={'labowner':UUID+'1','homereader':UUID+'2'}
REAL=runpy.run_path

def sha(b):return hashlib.sha256(b).hexdigest()
def obj(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def field(b):return struct.pack('>I',len(b))+b
def mock_signature(doc):
    # Deliberately NOT a valid SSH signature/key. Only the external authenticator double accepts it.
    sig=field(b'sk-ssh-ed25519@openssh.com')+field(hashlib.sha256(doc).digest())+b'\x05\0\0\0\1'
    return b'-----BEGIN SSH SIGNATURE-----\n'+base64.b64encode(b'SSHSIG\0\0\0\1'+field(b'not a public key')+field(b'unit')+field(b'')+field(b'sha256')+field(sig))+b'\n-----END SSH SIGNATURE-----\n'

class Control(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
    # Keep the protected v2 path-length constraints; no host fixture or checkout modified.
    cls.temp=tempfile.TemporaryDirectory(dir=Path.home(),prefix='.ha-src-');cls.s=Path(cls.temp.name);s=cls.s
    patches=sorted(PATCHES.glob('*.patch'));sources={'qualification/cases/official-clients.json','image/ovmf_test.py','image/cold-site.py'}
    for f in patches:sources.update(re.findall('^--- a/(.+)$',f.read_text(),re.M))
    runners=ROOT/'qualification/runners'
    sources.update(str(p.relative_to(ROOT)) for p in runners.glob('guest_homeassistant_*.cjs'))
    for n in ('homeassistant-browser.py','homeassistant_appliance.py','homeassistant_participation.py','home_phase_source.py','a12_private.py','portable_site.py',
              'guest_owner_mail.py','guest_keycloak_browser.py','guest_searxng.cjs','keykeeper-browser.py','guest_https_relay.py'):
        sources.add('qualification/runners/'+n)
    for rel in sorted(sources):
        p=s/rel;p.parent.mkdir(exist_ok=True,parents=True);shutil.copy2(ROOT/rel,p)
    subprocess.run(['git','init','-q'],cwd=s,check=True)
    subprocess.run(['git','add','--',*sorted(sources)],cwd=s,check=True)
    for f in patches:subprocess.run(['git','apply','--index',str(f)],cwd=s,check=True)
    cls.browser=s/'elf';cls.browser.write_bytes(b'\x7fELF not executable code');cls.browser.chmod(0o700)
    cls.module=s/'node_modules/playwright';cls.module.mkdir(parents=True);cls.core=s/'node_modules/playwright-core';cls.core.mkdir()
    for d in (cls.module,cls.core):(d/'package.json').write_text('{}')
    shutil.copyfile(ROOT/'qualification/runners/homeassistant_offline_page.cjs',cls.module/'index.js')
    cls.release=s/'readonly';cls.release.write_bytes(b'source control, not a disk');cls.release.chmod(0o400)
    cls.notice=s/'public';cls.notice.write_bytes(b'Parser control only.');cls.suite=s/'qualification'
    cls.manifest=cls.suite/'cases/manifest.json';row=next(r for r in json.loads(cls.manifest.read_bytes())['cases'] if r.get('adapter')=='runners/homeassistant-browser.py')
    cls.closure=sha(''.join(f'{name}\t{sha((cls.suite/name).read_bytes())}\n' for name in sorted({row['adapter'],row['runner'],*row['runnerFiles']})).encode())
    cls.pw=REAL(str(cls.suite/'runners/appliance_keycloak_case.py'))['playwright_tree'](cls.module)
 @classmethod
 def tearDownClass(cls):cls.temp.cleanup()
 def setUp(self):
    self.root=Path(tempfile.mkdtemp(dir=self.s,prefix='c'))/'case';self.world=self.root.parent/'world'
    self.world.write_bytes(obj({'subjects':SUB,'native':{},'enrolled':{},'states':{},'rows':{}}));self.seen=[];self.fault='';self.wayland=None
 def tearDown(self):
    if self.wayland:self.wayland.close()
 def get(self):return json.loads(self.world.read_bytes())
 def update(self,**changes):self.world.write_bytes(obj(dict(self.get(),**changes)))
 def load(self,script,*args,**kw):
    m=REAL(script,*args,**kw);n=Path(script).name
    if n=='appliance_keycloak_case.py':
        g=m['execute'].__globals__
        if self.fault!='live-hold':g['HOME_RELEASES']={sha(self.release.read_bytes())} # control artifact only
        g['PW_TREE']=self.pw;g['shutil']=NS(disk_usage=lambda _:NS(free=512*1024**3))
    if n=='homeassistant_participation.py':
        m['public_authority']=lambda:b'unit-only authority: no private key'
        g=m['decision'].__globals__;control=self
        class Endpoint:
            def __enter__(s):return s
            def __exit__(s,*a):pass
            def bind(s,path):s.root=Path(path).parent;Path(path).touch(mode=0o600)
            def listen(s,*a):pass
            def settimeout(s,*a):pass
            def accept(s):return s,None
            def sendall(s,b):
                d=json.loads(b)
                if 'nonce' in d:s.request=d
                else:control.update(native=d)
            def recvmsg(s,size):
                d=s.request;choice='decline' if (control.fault=='decline' or control.fault=='decline-finish' and d['stage']=='finish') else 'approve';control.seen.append(('presence',d['stage'],choice))
                if d['stage']=='open' and choice=='approve':
                    control.wayland=socket.socket(socket.AF_UNIX);control.wayland.bind(str(s.root/'display/wayland-0'))
                return choice.encode()+b'\n'+mock_signature(obj(dict(d,decision=choice))),[],0,None
        g['socket']=NS(socket=lambda *_:Endpoint(),AF_UNIX=1,SOCK_SEQPACKET=5)
        def verify(argv,*,input,**_):
            self.assertEqual(argv[1:3],['-Y','verify']);self.assertEqual(Path(argv[argv.index('-f')+1]).read_bytes(),b'unit-only authority: no private key');return NS(returncode=int(Path(argv[-1]).read_bytes()!=mock_signature(input)))
        g['subprocess']=NS(run=verify,DEVNULL=-1)
    if n=='guest_https_relay.py':
        m['relay_trust']=lambda ident,root,eps,cas:{a:(root/a,None) for a in cas};m['admit_browser']=lambda elf,h,mod:self.assertEqual(sha(elf.read_bytes()),h)
    if n=='guest_keycloak_browser.py':
        # Keep the real protected subprocess pipe and its framing/deadlines.
        m.update(bind_namespace=lambda:None,empty_nss=lambda _:None,issuer_discovery=lambda _:None,local_command=lambda *a:None,
                 browser_helper=lambda:NS(totp=lambda *a:'000000'))
        @contextmanager
        def isolated(_):yield ()
        m['isolated_environment']=isolated
    if n=='guest_owner_mail.py':
        @contextmanager
        def inbox(ca,pin,pwd,login):yield login
        m['_inbox']=inbox
        def mail(name,secs,verify):
            # Generate a bounded in-memory MIME message at the actual mailbox boundary. The service's real parser must bind subject/recipient/client.
            login=name.split('@')[0];recipient=login+('@p0.invalid' if login=='labowner' else '@p0.home.arpa');issuer='https://auth.p0.home.arpa/realms/p0v3'
            payload={'iss':issuer,'sub':SUB[login],'typ':'verify-email','eml':recipient,'azp':'p0v3-edge','exp':__import__('time').time()+300}
            part=base64.urlsafe_b64encode(obj(payload)).rstrip(b'=').decode();link=issuer+'/login-actions/action-token?key=header.'+part+'.unit&client_id=p0v3-edge'
            return verify(('From: p0verify@p0.home.arpa\nTo: '+recipient+'\nContent-Type: text/plain\n\n'+link+'\n').encode())
        m['_await_link']=mail
    if n=='cold-site.py':m['check_site']=lambda fd:self.assertEqual(os.pread(fd,64,0),b'unit disk bytes')
    if n=='test-private-browser-transport.py':
        g=m['launch'].__globals__
        def fresh(work,_):p=work/'site.raw';p.write_bytes(b'unit disk bytes');return p,UUID+'3'
        def cold(work,p,_):q=work/'restore.raw';shutil.copyfile(p,q);return q,g['file_identity'](p),g['digest'](p)
        g.update(standalone_image=lambda _:None,new_site=fresh,cold_copy=cold,run_phase=self.product_boundary)
        m['standalone_image']=g['standalone_image']
    return m
 def product_boundary(self,args,image,browser,phase_dir,disk,site,commission,cmd,*,phase,custody_root,policy_sha):
    p={'first-use':'install','reboot':'reboot','restore':'restore'}[phase];self.seen.append(('guest',p));first=p=='install'
    self.assertEqual(first,commission is not None);self.assertEqual(phase_dir.name,phase);self.assertEqual(disk.name,'restore.raw' if p=='restore' else 'site.raw')
    if first:self.assertTrue(commission.startswith(b'P0-COMMISSION-HOMEASSISTANT1\n'));self.assertEqual(sha(commission),policy_sha)
    if p=='restore' and self.fault=='foreign-receipt':
        receipt=custody_root/'homeassistant/finish.receipt';receipt.write_bytes((custody_root/'homeassistant/open.receipt').read_bytes())
    if p=='restore' and self.fault in ('promoted','wrong-row','recovery-write'):self.update(fault=self.fault)
    key=sha(b'key').encode();cert=lambda x:b'-----BEGIN CERTIFICATE-----\n'+x+b'\n-----END CERTIFICATE-----\n'
    site=UUID+'3' if self.fault!='wrong-site' or p!='restore' else UUID+'4'
    data='\n'.join([site,policy_sha,*SUB.values(),*[sha(h.encode()) for h in ('issuer','edge','home')],'']).encode()+cert(b'QUFB')+cert(b'QkJC')
    if first:data+=b''.join(sha(str(i).encode()).encode()+b'\n' for i in range(4))+key+b'\n'+cert(b'Q0ND')
    if p=='restore' and self.fault=='recovery-bootstrap':data+=key+b'\n'
    self.assertEqual(cmd[:4],['/usr/bin/python3','-IB',str(self.suite/'runners/homeassistant_appliance.py'),p]);self.assertEqual(Path(cmd[4]),custody_root/'homeassistant')
    self.load(cmd[2])['worker'](p,Path(cmd[4]),cmd[5],Path(cmd[6]),Path(cmd[7]),cmd[8],data)
 def execute(self):
    args=['--execute-appliance-browser',KEY,sha(self.manifest.read_bytes()),self.closure,str(self.release),sha(self.release.read_bytes()),str(self.root),str(self.browser),sha(self.browser.read_bytes()),str(self.module),str(self.notice),'--accept-disposable-qbt-notice']
    if self.fault!='no-opt-in':args.insert(-1,'--opt-in-home-checklist')
    # Capture static status labels; never print or retain synthetic phase receipts.
    with patch.object(runpy,'run_path',self.load),patch.dict(os.environ,HA_OFFLINE_WORLD=str(self.world)),redirect_stdout(io.StringIO()):
        self.load(self.suite/'scripts/qualified-runner.py')['appliance_browser'](args)
 def test_entry(self):
    self.execute();self.assertEqual(self.seen,[('guest','install'),('presence','open','approve'),('presence','finish','approve'),('guest','reboot'),('guest','restore')]);self.assertEqual(set(self.get()['states']),{'input_boolean.reading_check','input_boolean.reading_complete'})
 def test_decline(self):
    self.fault='decline'
    with self.assertRaises(RuntimeError):self.execute()
    self.assertEqual(self.seen,[('guest','install'),('presence','open','decline')]);self.assertFalse(self.get()['enrolled']);self.assertFalse(self.get()['native'])
 def test_decline_finish(self):
    self.fault='decline-finish'
    with self.assertRaises(RuntimeError):self.execute()
    self.assertEqual(self.seen[-1],('presence','finish','decline'));self.assertFalse(self.get()['states'])
 def test_no_opt_in(self):
    self.fault='no-opt-in'
    with self.assertRaises(ValueError):self.execute()
    self.assertFalse(self.root.exists());self.assertFalse(self.seen)
 def test_hold(self):
    self.fault='live-hold'
    with self.assertRaises(ValueError):self.execute()
    self.assertFalse(self.root.exists());self.assertFalse(self.seen)
 def reject_restore(self,fault):
    self.fault=fault
    with self.assertRaises(RuntimeError):self.execute()
    self.assertEqual(self.seen[-1],('guest','restore'));self.assertFalse((self.root/'restore-result.json').exists())
 def test_recovery_role(self):self.reject_restore('promoted')
 def test_recorder_substitution(self):self.reject_restore('wrong-row')
 def test_recovery_with_bootstrap(self):self.reject_restore('recovery-bootstrap')
 def test_recovery_write(self):self.reject_restore('recovery-write')
 def test_wrong_signed_stage(self):self.reject_restore('foreign-receipt')
 def test_foreign_site(self):self.reject_restore('wrong-site')

if __name__=='__main__':unittest.main()

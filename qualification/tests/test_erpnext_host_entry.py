#!/usr/bin/env python3
"""Stage all ERP diffs on disposable tracked source; run the v2 host entry with
external disk/VM, TLS, mailbox, clock and Playwright I/O doubles. No release or
product is opened. The actual ERP code, grants, CDP predicates and original
chain run in all three phases. Never serialize a synthetic appliance receipt.
"""
import asyncio
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
KEY = 'erpnext--workflow--web--browser'
SHA = lambda b: hashlib.sha256(b).hexdigest()
RAW = lambda v: json.dumps(v, sort_keys=True, separators=(',',':')).encode()
CERT = b'-----BEGIN CERTIFICATE-----\nU291cmNlVGVzdA==\n-----END CERTIFICATE-----\n'
UID = lambda i: '00000000-0000-4000-8000-'+str(i).zfill(12)
# No notice acceptance, real addresses, usable passwords or verification token.
POLICY = b'P0-COMMISSION-ERP1\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\nerp-restricted=deskguest\nSynthetic display only.\n'

def need(v):
    if not v: raise AssertionError('offline boundary mismatch')

def stage(src):
    paths=subprocess.check_output(['git','ls-files','-z'],cwd=ROOT).decode().strip('\0').split('\0')
    for n in paths:
        if not (ROOT/n).is_file() or (ROOT/n).is_symlink(): continue
        dest=src/n;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/n,dest);shutil.copymode(ROOT/n,dest)
    for diff in sorted((src/'qualification/coordination/browser-audit/erpnext-proposals').glob('*.patch')):
        subprocess.run(['patch','--batch','--forward','-s','-p1','-i',diff],cwd=src,check=True)
    subprocess.run(['bash','-n',src/'image/tests/private-browser-transport.sh'],check=True)
    observer=(src/'image/tests/private-browser-transport.sh').read_text().split("<<'PERL'\n",1)[1].split('\nPERL',1)[0]
    subprocess.run(['perl','-c'],input=observer.encode(),stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=True)

class Model:
    def __init__(self,src,root):
        self.suite=src/'qualification';self.root=root
        self.module=root/'node_modules/playwright'; self.module.mkdir(parents=True);core=self.module.parent/'playwright-core';core.mkdir()
        for d in (core,self.module):(d/'package.json').write_text('{}')
        shutil.copyfile(ROOT/'qualification/tests/erpnext_offline_playwright.cjs',self.module/'index.js')
        self.browser=root/'not-an-executable-image';self.browser.write_bytes(b'\x7fELF offline inert marker');self.browser.chmod(0o500)
        self.image=root/'not-a-vm-image';self.image.write_bytes(b'ERP testing marker - never boot');self.image.chmod(0o400)
        self.imagepin=SHA(self.image.read_bytes());self.policy=root/'public-policy';self.policy.write_bytes(POLICY)
        self.load=runpy.run_path
        self.w=SimpleNamespace(**self.load(str(self.suite/'runners/guest_erpnext_worker.py')))
        self.ident=SimpleNamespace(**self.load(str(self.suite/'runners/guest_keycloak_browser.py')))
        self.people={};self.values=[SHA(('offline'+str(i)).encode()) for i in range(6)]
        self.p={'siteId':UID(1),'policySha256':SHA(POLICY),'imageSha256':self.imagepin,'company':self.w.COMPANY,'actors':{}}
        for i,(r,l) in enumerate(zip(self.w.GROUPS,['labowner','deskguest'])):
            a={'login':l,'subject':UID(2+i),'email':l+('@p0.invalid' if not i else '@p0.home.arpa')};self.p['actors'][r]=a
            self.people[l]={**a,'temporary':SHA(self.values[i*3].encode()),'native':SHA(self.values[i*3+2].encode()),'enrolled':False,
                            'role':('P0v3 Ledger Operator','P0v3 Desk Visitor')[i],'groups':','.join(self.w.GROUPS[r])}
        self.company={'doctype':'Company','owner':'Administrator','name':self.w.COMPANY,'company_name':self.w.COMPANY,'country':'Australia','abbr':'WCW','default_currency':'AUD','creation':'2026-01-01 08:00:00.123456'}
        self.db=root/'product-model.json';self.log=[];self.closures=[]
    def handoff(self,phase):
        install=phase=='install';records=self.parent/'operator'/'erpnext'
        if install:
            records.mkdir(parents=True,mode=0o700)
            def native(p):
                if p.endswith('get_logged_user'):return {'message':'Administrator'}
                if p.endswith('=1'):return {'data':[]}
                if p.endswith('=2'):return {'data':[{'name':self.company['name']}]}
                need(p=='/api/resource/Company/Wattle%20Creek%20Workshop');return {'data':self.company}
            def get(url,*,allow_redirects,timeout,stream,headers):
                need(url.startswith('https://erp.p0.home.arpa/api/') and not allow_redirects and stream and timeout==10)
                data=RAW(native(url.removeprefix('https://erp.p0.home.arpa')))
                return contextlib.nullcontext(SimpleNamespace(url=url,status_code=200,history=[],headers={'Content-Type':'application/json'},
                    raw=SimpleNamespace(read=lambda limit,decode_content:data[:limit])))
            session=SimpleNamespace(get=get,trust_env=False,verify=True)
            args=(self.ident,records,RAW(self.p),POLICY,'Administrator',session)
            intent=self.w.operator_witness(*args)
            self.w.operator_witness(*args,intent_pin=intent)
        def line(k):return (records/k).read_bytes()
        pins=[SHA(k.encode()) for k in self.w.HOSTS]
        return b'\n'.join([x.encode() for x in [UID(1),SHA(POLICY),UID(2),UID(3),*pins]]+[line('setup.intent.json'),line('setup.company.json'),b''])+CERT*2+(('\n'.join(self.values+['f'*64])+'\n').encode()+CERT if install else b'')
    def read_mail(self,box,seconds,parse):
        a=self.people[box.split('@')[0]];issuer='https://auth.p0.home.arpa/realms/p0v3'; claim=RAW({'iss':issuer,'sub':a['subject'],'typ':'verify-email','eml':a['email']});mid=base64.urlsafe_b64encode(claim).decode().rstrip('=')
        return parse(('From: p0verify@p0.home.arpa\nTo: '+a['email']+'\n\n'+issuer+'/login-actions/action-token?client_id=p0v3-edge&key=model.'+mid+'.unsigned\n').encode())
    def boot(self,args,image,browser,phase_dir,disk,uuid,commission,command,*,phase,custody_root,policy_sha):
        # Boundary of run_phase: no VM, disk mount, listener, virtio or unshare.
        # Deliver the same phase-specific E/J body to the actual selected process entry.
        need((phase=='first-use' and commission==POLICY) or (phase!='first-use' and commission is None))
        need(command[:4]==['/usr/bin/python3','-IB',str(self.suite/'runners/erpnext-browser.py'),'--guest-phase']);need(command[4]==dict(zip(('first-use','reboot','restore'),self.w.PHASES))[phase]);self.log.append(command[4]);data=self.handoff(command[4]);m=json.loads(self.db.read_bytes())
        if phase=='restore':
            m['fault']=self.fault
            if self.fault=='replacement-company':m['company']['creation']='2026-02-01 08:00:00.123456'
            self.db.write_bytes(RAW(m))
        # Exercise real isolated() frame selection, listener topology, command
        # check and runner wait. Only virtio, listener sockets and unshare/exec
        # are modeled; the child still evaluates erpnext-browser.py as __main__.
        async def exercise():
            reader=asyncio.StreamReader(); op=b'E' if phase=='first-use' else b'J'
            reader.feed_data(self.tr['HEADER'].pack(op,0,len(data))+data)
            async def closed(): pass
            async def connect(*_):return reader,SimpleNamespace(close=lambda:None,wait_closed=closed)
            listeners=[]
            async def listen(_,host,port,**kw):
                need(host=='127.0.0.1');listeners.append(port);return contextlib.nullcontext()
            async def child(*cmd,**kw):
                need(list(cmd[:7])==['unshare','-U','--map-user=1000','--map-group=1000','setpriv','--no-new-privs','--'] and list(cmd[7:])==command)
                proc=SimpleNamespace(returncode=None)
                async def communicate(b):
                    try:
                        with patch.object(sys,'argv',list(cmd[9:])),patch.object(sys,'stdin',SimpleNamespace(buffer=io.BytesIO(b))):self.load(cmd[9],run_name='__main__')
                    except SystemExit:proc.returncode=1
                    else:proc.returncode=0
                proc.communicate=communicate;return proc
            isolated=self.tr['isolated'];gg=isolated.__globals__
            with patch.dict(gg,{'namespace_setup':lambda *_:None,'connect':connect}),patch.object(asyncio,'start_server',listen),patch.object(asyncio,'create_subprocess_exec',child):
                await isolated(phase_dir,'offline',browser,2,8,command,custody_root=custody_root,phase=phase,policy_sha=policy_sha,erpnext=True)
            need(listeners==([443,2993] if phase=='first-use' else [443]))
        asyncio.run(exercise())
    def load_module(self,name,*a,**kw):
        ns=self.load(name,*a,**kw);file=Path(name).name
        if file=='appliance_keycloak_case.py':
            g=ns['execute'].__globals__;need(g['ERP_IMAGES']==frozenset());g['shutil']=SimpleNamespace(disk_usage=lambda _:SimpleNamespace(free=2**40));g['ERP_IMAGES']={self.imagepin};g['PW_TREE']=g['playwright_tree'](self.module)
        if file=='test-private-browser-transport.py':
            self.tr=ns
            g=ns['cycle'].__globals__;g['standalone_image']=lambda p:need(p==self.image)
            def disk(root,_):
                p=root/'site.raw';p.write_bytes(b'not a disk');return p,UID(1)
            def copy(root,source,_):
                dest=root/'restored.raw';shutil.copyfile(source,dest);return dest,g['file_identity'](source),SHA(source.read_bytes())
            g.update(new_site=disk,cold_copy=copy,run_phase=self.boot)
        if file=='cold-site.py':ns['check_site']=lambda fd:need(os.pread(fd,10,0)==b'not a disk')
        if file=='guest_erpnext_host.py':
            g=ns['consume'].__globals__;i=g['identity'];r=g['relay'];m=g['mail']
            i.bind_namespace=lambda:None;i.empty_nss=lambda _:None;i.issuer_discovery=lambda _:None;i.local_command=lambda *args:None
            r.relay_trust=lambda _,d,ep,roots:{name:(d/(name+'.pem'),None) for name in roots}
            m._inbox=lambda ca,pin,password,login:contextlib.nullcontext(login);m._await_link=self.read_mail
            g['w'].exchange.__globals__['time']=SimpleNamespace(time=lambda:0,sleep=lambda _:None)
        return ns
    def run(self,fault=''):
        self.fault=fault;self.parent=self.root/(fault or 'positive');self.parent.mkdir(mode=0o700);dest=self.parent/'case';self.log=[];self.closures=[]
        self.db.write_bytes(RAW({'people':self.people,'company':self.company,'fault':''}));manifest=self.suite/'cases/manifest.json';row=next(r for r in json.loads(manifest.read_bytes())['cases'] if r.get('adapter')=='runners/erpnext-browser.py');files=sorted({row['runner'],row['adapter'],*row['runnerFiles']});fp=SHA(''.join(n+'\t'+SHA((self.suite/n).read_bytes())+'\n' for n in files).encode());gate=self.load(str(self.suite/row['runner']))['appliance_browser'];g=gate.__globals__;save=g['save']
        def offline_save(path,value):
            if path.name in ('install-result.json','reboot-check.json','restore-result.json'):
                self.closures.append((path.name,value['originalErpDeskOracleSha256']))
            return save(path,{'notEvidence':'offline-control','commitment':SHA(RAW(value))})
        g['save']=offline_save
        argv=['--execute-appliance-browser',KEY,SHA(manifest.read_bytes()),fp,str(self.image),self.imagepin,str(dest),str(self.browser),SHA(self.browser.read_bytes()),str(self.module),str(self.policy),'--use-disposable-erp-policy']
        # Ensure even a changed branch cannot start a guest or an external utility.
        popen=subprocess.Popen
        def node_only(cmd,*a,**kw):
            need(cmd[:2]==['/usr/bin/node',self.suite/'runners/guest_erpnext_driver.cjs'] and cmd[2]==self.module and cmd[3]==self.browser);return popen(cmd,*a,**kw)
        failed=False
        with patch.object(runpy,'run_path',self.load_module),patch.object(subprocess,'Popen',node_only),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            try:gate(argv)
            except (RuntimeError, ValueError,SystemExit):
                if not fault:raise
                failed=True
        need(self.log==['install','reboot','restore'] and failed==bool(fault));need(len(self.closures)==(2 if fault else 3) and len(set(o for _,o in self.closures))==1)
        need((dest/'restore-result.json').exists() != bool(fault))

def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir='/var/tmp',prefix='erp-src-') as d:
        root=Path(d);src=root/'src';stage(src);model=Model(src,root)
        for fault in ('','wrong-actor','replacement-company','recovery-write'):model.run(fault)
    print('ERP1 staged v2 entry: three original phases checked; wrong actor, replacement Company and recovery write rejected; OFFLINE ONLY')

if __name__=='__main__':main()

"""Apply every proposal to disposable source. Exercise the actual selected Python v2
entry. External hardware, commissioned image, guest endpoints, browser DOM/CDP,
TLS/NSS/IMAP and age I/O are models. No VM/browser/issuer/network is started.
"""
import asyncio
import base64
import contextlib
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch
from uuid import uuid4

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
PROPOSALS=HERE.parent/'coordination/browser-audit/proposals'
KEY='prometheus--workflow--web--browser'
ISS='https://auth.p0.home.arpa/realms/p0v3'
PHASES=['first-use','reboot','restore']
def sha(b):return sha256(b).hexdigest()
def raw(x):return json.dumps(x,separators=(',',':'),sort_keys=True).encode()
def load(p):return runpy.run_path(str(p))

def staged(root):
    patches=[PROPOSALS/('prometheus'+suffix+'.patch') for suffix in ('','-phase','-roster','-manifest','-supervisor')]
    def copy(name):
        dest=root/name
        if not dest.exists():dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(ROOT/name,dest)
    for p in patches:
        for name in re.findall(r'^--- a/(.+)$',p.read_text(),re.M):copy(name)
    for p in patches:subprocess.run(['git','apply','--no-index','--whitespace=error',str(p)],cwd=root,check=True)
    manifest=root/'qualification/cases/manifest.json';doc=json.loads(manifest.read_bytes());row=next(r for r in doc['applianceCases'] if r['serviceId']=='prometheus')
    assert doc['cases']==json.loads((ROOT/'qualification/cases/manifest.json').read_bytes())['cases']
    files=sorted(set([row['runner'],row['adapter'],*row['runnerFiles']]))
    for f in files:copy('qualification/'+f)
    for f in ['image/cold-site.py','image/ovmf_test.py']:copy(f)
    assert os.access(root/'qualification'/row['adapter'],os.X_OK)
    for f in ['image/tests/private-browser-transport.sh','image/guest/site-commission.sh','image/guest/site-render.sh']:
        subprocess.run(['bash','-n',root/f],check=True)
    cfg=(ROOT/'graph/resources/fragments/v3/prometheus/r2/prometheus.yml').read_bytes()
    assert b'rule_files' not in cfg and b'prometheus:9090' in cfg and sha(cfg) in (root/'image/tests/private-browser-transport.sh').read_text()
    return sha(manifest.read_bytes()),sha(''.join(f'{f}\t{sha((root/"qualification"/f).read_bytes())}\n' for f in files).encode())

class Proxy:
    def __init__(self,base,**overrides):self.base=base;self.__dict__.update(overrides)
    def __getattr__(self,k):return getattr(self.base,k)

class IO:
    def __init__(self,root,src,fault):
        self.root,self.src,self.fault=root,src,fault;self.boots=[];self.image=root/'image';self.image.write_bytes(b'offline immutable model');self.image.chmod(0o400)
        self.elf=root/'elf';self.elf.write_bytes(b'\x7fELF model only, never executed');self.elf.chmod(0o500)
        self.pw=root/'node_modules/playwright';self.pw.mkdir(parents=True);(self.pw.parent/'playwright-core').mkdir()
        for p in (self.pw,self.pw.parent/'playwright-core'):(p/'package.json').write_text('{"version":"1.58.2"}')
        shutil.copyfile(HERE/'test_guest_prometheus_playwright.cjs',self.pw/'index.js');self.pre=root/'kernel.cjs'
        self.pre.write_text("const fs=require('node:fs'),read=fs.readFileSync;fs.readFileSync=function(p,...a){return p==='/proc/net/dev'?'h1\\nh2\\nlo: 0\\n':read.call(fs,p,...a);};")
        self.case=root/'c';self.policy=root/'policy';self.policy.write_bytes(b'P0-COMMISSION-PROMETHEUS-V1\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\nSource control only; no consent.\n')
        self.ca=Path('/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt').read_bytes();self.leaf=sha(b'model leaf');self.site=str(uuid4())
        self.box=secrets.token_hex(32);self.ownerbox=secrets.token_hex(32);self.predecessor=[];self.enrolled=set()
    def new_disk(self,work,_):
        people={}
        for i,(login,email,groups) in enumerate([('labowner','labowner@p0.invalid','operators,users'),('metricsvisitor','metricsvisitor@p0.home.arpa','')]):
            people[login]=dict(login=login,email=email,groups=groups,subject=str(uuid4()),password=secrets.token_hex(32),verified=False,seed=base64.b32encode(secrets.token_bytes(20)).decode())
        def link(a,client):
            key=base64.urlsafe_b64encode(raw(dict(iss=ISS,sub=a['subject'],typ='verify-email',eml=a['email']))).rstrip(b'=').decode();return ISS+'/login-actions/action-token?client_id='+client+'&key=test.'+key+'.test'
        e=1800000000;self.dbfile=work/'site.raw';self.dbfile.write_bytes(raw(dict(people=people,ownerLink=link(people['labowner'],'account-console'),link=link(people['metricsvisitor'],'p0v3-edge'),end=e,samples=[[e-45,str(e-90)],[e-30,str(e-90)],[e-15,str(e-90)]])))
        return self.dbfile,self.site
    def db(self):return json.loads(self.disk.read_bytes())
    def env(self):return dict(NODE_OPTIONS='--require='+str(self.pre),METRICS_TEST_DISK=str(self.disk),METRICS_TEST_BOOT=self.phase,METRICS_TEST_FAULT=self.fault)
    def identity(self,m):
        m.bind_namespace=lambda:None;m.local_command=lambda *a:b'';m.trust_context=lambda *a:None;m.empty_nss=lambda _:None;m.install_ca=lambda *_:None
        original=m.isolated_environment
        @contextlib.contextmanager
        def env(tmp):
            with original(tmp) as dbs,patch.dict(os.environ,self.env()):yield dbs
        m.isolated_environment=env
        def get(_,url,bearer=None):
            if url==m.DISCOVERY:return 200,raw(dict(issuer=ISS,authorization_endpoint=m.OIDC+'auth',token_endpoint=m.OIDC+'token',userinfo_endpoint=m.USERINFO))
            assert url==m.USERINFO
            if bearer is None:return 401,b'{}'
            a=self.db()['people']['labowner'];assert bearer=='unit-account-token' and a['verified'];return 200,raw(dict(sub=a['subject'],email=a['email'],preferred_username=a['login']))
        m.native_get=get
        return m
    def mailbox(self,host,port,**_):
        test=self;assert (host,port)==('mail',2993) and self.phase=='first-use'
        class Imap:
            sock=NS(getpeercert=lambda binary_form=False:b'model leaf' if binary_form else {'subjectAltName':[('DNS','mail')]})
            def login(s,name,pw):
                owner=name=='labowner@p0.home.arpa';assert owner or name=='metricsvisitor@p0.home.arpa';assert pw==(test.ownerbox if owner else test.box)
                assert name not in test.enrolled;test.enrolled.add(name);s.opened=False;db=test.db();person=db['people']['labowner' if owner else 'metricsvisitor'];link=db['ownerLink' if owner else 'link'];s.msg=f'From: p0verify@p0.home.arpa\r\nTo: {person["email"]}\r\n\r\n{link}\r\n'.encode();return 'OK',[]
            def select(s,name,readonly):assert name=='INBOX' and readonly;return 'OK',[]
            def uid(s,cmd,uid,arg):
                if cmd=='search':v=b'1' if s.opened else b'';s.opened=True;return 'OK',[v]
                return 'OK',[(b'body',s.msg)] if arg.startswith('(BODY') else [f'RFC822.SIZE {len(s.msg)}'.encode()]
            def logout(s):pass
        return Imap()
    def configure(self,tr):
        self.tr=g=tr['launch'].__globals__;g['FIRMWARE']=self.root;(self.root/'OVMF_VARS_4M.fd').touch();g['new_site']=self.new_disk
        g['standalone_image']=lambda image:None;g['fsck']=lambda path:json.loads(path.read_bytes());g['powerdown']=lambda q:None
        g['quiet']=self.quiet;g['cold_command']=self.cold;g['namespace_setup']=lambda *args:None;g['connect']=self.connect
        g['asyncio']=Proxy(asyncio,create_subprocess_exec=self.spawn,start_server=self.listener);g['subprocess']=Proxy(subprocess,Popen=self.popen)
        # All other subprocess paths in this harness are denied except the fixed Node drivers.
    def quiet(self,cmd,*args,**kwargs):
        if cmd[0]=='mount':return b''
        if cmd[0]=='age-keygen':return b'age1'+b'a'*58
        raise AssertionError('unexpected external command')
    def cold(self,args,*_):
        op,src,_,dest=args;assert op in ('backup','restore');shutil.copyfile(src,dest);dest.chmod(0o600)
    def popen(self,argv,**kw):
        g=self.tr
        class Proc:
            def __enter__(s):return s
            def __exit__(s,*_):pass
            def poll(s):return s.returncode
            def wait(s,**_):s.returncode=0;return 0
        proc=Proc()
        if argv[0]=='qemu-system-x86_64':
            self.phase=kw['cwd'].name;self.boots.append(self.phase);self.disk=self.dbfile if self.phase!='restore' else self.dbfile.parent/'restored.raw';self.before=self.disk.read_bytes()
            assert self.boots==PHASES[:len(self.boots)] and any(f'file={self.disk}' in str(a) for a in argv) and (self.phase!='restore' or all(f'file={self.dbfile},' not in str(a) for a in argv))
            assert ('p0-commission-v1' in ' '.join(map(str,argv)))==(self.phase=='first-use');proc.returncode=None
            proc.stdout=io.BytesIO(g['INIT_READY']+b'\nUnmounted unit var-lib-p0.mount /var/lib/p0.\nSystem Power Off\n');return proc
        assert argv[0]=='unshare' and '--metrics-fd' in argv and kw['pass_fds']==(int(argv[argv.index('--metrics-fd')+1]),)
        k=argv.index('--isolated');g['FIXTURE_ALIAS']=Path(argv[k+1])/'test-alias';self.framebuf=self.frames();
        with patch.object(sys,'argv',[argv[k-1],*argv[k:]]):proc.returncode=g['main']()
        if self.phase!='first-use':assert self.before==self.disk.read_bytes()
        return proc
    def frames(self):
        g=self.tr;db=self.db();o,x=db['people']['labowner'],db['people']['metricsvisitor'];first=self.phase=='first-use'
        # Run the guest relay's actual handoff serializer against a regular file.
        # Stop before its socket loop; only guest observations/virtio are doubles.
        src=(self.src/'image/tests/private-browser-transport.sh').read_text().split("<<'PERL'\n",1)[1]
        self.serializer,sep,_=src.partition('my $mail_opened = 0;');assert sep and 'IO::Socket::INET->new' not in self.serializer
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            def file(name,*fields):
                p=Path(tmp)/name;p.write_bytes(b'\n'.join(f.encode() if isinstance(f,str) else f for f in fields));return str(p)
            wire=file('port');handoff=file('site',*([o['password']] if first else []),self.site,sha(self.policy.read_bytes()),self.leaf,o['subject'],self.ca)
            pins=file('pins',self.leaf,self.leaf,self.leaf,self.ca);mail=file('mail',self.ownerbox,self.leaf,self.ca) if first else ''
            cfg=(ROOT/'graph/resources/fragments/v3/prometheus/r2/prometheus.yml').read_bytes()
            if self.fault=='foreign-config' and self.phase=='restore':cfg+=b'\nrule_files: [test.yml]\n'
            extra=file('metrics',x['subject'],self.leaf,sha(self.ca),sha(cfg),*([x['password'],self.box] if first else []),b'')
            subprocess.run(['/usr/bin/perl','-',wire,'unused',handoff,'I' if first else 'V',pins,'unused' if first else '',mail,extra],input=self.serializer.encode(),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3,check=True)
            return Path(wire).read_bytes()
    async def connect(self,*args):
        reader=asyncio.StreamReader();reader.feed_data(self.framebuf)
        async def closed():pass
        return reader,NS(close=lambda:None,wait_closed=closed)
    async def listener(self,fn,host,port,**_):
        class Server:
            sockets=[NS(getsockname=lambda:(host,port))]
            async def __aenter__(s):return s
            async def __aexit__(s,*exc):pass
        return Server()
    async def spawn(self,*argv,**kw):
        t=self;g=self.tr;root=self.dbfile.parent;name=Path(argv[argv.index('-IB')+1]).name
        assert argv[:2]==('unshare','-U') and name in ('guest_keycloak_browser.py','guest_prometheus_broker.py')
        class Proc:
            returncode=None
            async def wait(s):
                assert name=='guest_keycloak_browser.py';b=g['metrics_broker']();m=t.identity(b['load']('guest_keycloak_browser'));verify='--verify-owner-delivery' in argv;assert verify==(t.phase=='first-use')
                with m.fixture(root/'keycloak') as fd:m.execute(root/'keycloak',fd,t.phase,t.elf,sha(t.elf.read_bytes()),t.pw,['test'],account_ui=True,verify_delivery=verify)
                t.predecessor.append(t.phase);s.returncode=0;return 0
            async def communicate(s,data):
                assert name=='guest_prometheus_broker.py' and argv[-6:-1]==(t.phase,str(root),str(t.elf),str(t.pw),sha(t.elf.read_bytes())) and kw['pass_fds']==(int(argv[-1]),)
                b=g['metrics_broker']();worker=b['worker'];wg=worker.__globals__;orig=wg['load'];wg['transport'].time=Proxy(__import__('time'),sleep=lambda _:None)
                def modules(n):
                    m=orig(n)
                    if n=='guest_keycloak_browser':return t.identity(m)
                    if n=='guest_https_relay':m.relay_trust=lambda _,tmp,ends,roots:{k:(tmp/(k+'.pem'),None) for k in roots}
                    return m
                wg['load']=modules
                with socket.socket(fileno=os.dup(int(argv[-1]))) as sock:
                    sock.settimeout(8);worker(b['Channel'](sock),root,t.phase,t.elf,t.pw,sha(t.elf.read_bytes()),data or None)
                s.returncode=0;return b'',b''
        return Proc()

class TestEntry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix='prom-source-');cls.addClassCleanup(cls.tmp.cleanup);cls.src=Path(cls.tmp.name);cls.pins=staged(cls.src)
    def control(self,fault):
        with tempfile.TemporaryDirectory(prefix='p0m-',dir=Path.home()) as tmp:
            root=Path(tmp);t=IO(root,self.src,fault);run=self.src/'qualification/scripts/qualified-runner.py';real=runpy.run_path
            def entry(args):
                with patch.object(sys,'argv',[str(run),*args]):real(str(run),run_name='__main__')
            args=['--execute-appliance-browser',KEY,*self.pins,str(t.image),sha(t.image.read_bytes()),str(t.case),str(t.elf),sha(t.elf.read_bytes()),str(t.pw),str(t.policy),'--supplied-commission-policy']
            with self.assertRaises(SystemExit) as refused,contextlib.redirect_stderr(io.StringIO()) as log:entry(args)
            self.assertEqual(refused.exception.code,1);self.assertIn('unapproved Prometheus roster image',log.getvalue())
            self.assertFalse(t.case.exists()) # unchanged production admission cannot dispatch
            def inject(path,*a,**kw):
                m=real(path,*a,**kw);n=Path(path).name
                if n=='appliance_keycloak_case.py':
                    g=m['execute'].__globals__;g['PROMETHEUS_IMAGES']={sha(t.image.read_bytes())};g['PW_TREE']=m['playwright_tree'](t.pw);g['shutil']=Proxy(shutil,disk_usage=lambda _:NS(free=200*1024**3))
                if n=='test-private-browser-transport.py':t.configure(m)
                if n=='cold-site.py':m['check_site']=lambda fd:json.loads(os.pread(fd,16384,0)) # model format, real exclusive lease
                return m
            real_send=socket.socket.sendall;acks=[]
            def wire(sock,data,*args):
                if data[4:12]==b'{"ack":"':
                    pin=json.loads(data[4:])['ack'];matches=[p for p in t.case.glob('prometheus-excluded-*.intent.json') if sha(p.read_bytes())==pin]
                    self.assertEqual(len(matches),1);self.assertNotIn(pin,acks);self.assertEqual(t.phase,'first-use');acks.append(pin)
                    if fault=='lost-ack':sock.shutdown(socket.SHUT_RDWR);raise BrokenPipeError('offline lost acknowledgement')
                return real_send(sock,data,*args)
            real_popen=subprocess.Popen
            def node_only(argv,**kw):
                if argv[:2]==['/usr/bin/perl','-']:
                    self.assertTrue(Path(argv[2]).is_relative_to(root));return real_popen(argv,**kw)
                self.assertEqual(argv[0],'/usr/bin/node');self.assertIn(str(t.pw),list(map(str,argv)));self.assertTrue(argv[1]=='-e' or Path(argv[1])==self.src/'qualification/runners/guest_prometheus_driver.cjs');return real_popen(argv,**kw)
            with patch.object(runpy,'run_path',inject),patch.object(socket.socket,'sendall',wire),patch('imaplib.IMAP4_SSL',t.mailbox),patch.object(subprocess,'Popen',node_only),patch.object(socket.socket,'connect',side_effect=AssertionError('network disabled')),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()) as log:
                if fault:
                    with self.assertRaises(SystemExit) as stopped:entry(args)
                    self.assertEqual(stopped.exception.code,1);self.assertIn('stopped: '+('first-use' if fault=='lost-ack' else 'restore'),log.getvalue())
                else:entry(args)
            if fault=='lost-ack':
                self.assertEqual(t.boots,['first-use']);self.assertEqual(len(acks),1);self.assertTrue((t.case/'prometheus-excluded-temporary-password.intent.json').is_file());self.assertFalse((t.case/'install-result.json').exists());self.assertFalse(t.db()['people']['metricsvisitor']['verified']);return
            self.assertEqual(len(acks),4);self.assertEqual(t.boots,PHASES);self.assertEqual(t.predecessor,PHASES[:-1] if fault=='foreign-config' else PHASES);self.assertEqual(len(t.enrolled),2)
            pin=sha((t.case/'prometheus-original-window.json').read_bytes());self.assertEqual(json.loads((t.case/'install-result.json').read_bytes())['originalPrometheusWindowSha256'],pin)
            self.assertEqual(len(list(t.case.glob('prometheus-excluded-*.intent.json'))),4);self.assertEqual((t.case/'restore-result.json').exists(),not fault)
            if not fault:
                result=json.loads((t.case/'restore-result.json').read_bytes());self.assertEqual(result['originalPrometheusWindowSha256'],pin);self.assertEqual(result['stoppedSourceSha256'],sha(t.dbfile.read_bytes()));self.assertFalse(t.dbfile.samefile(t.disk));self.assertEqual(t.dbfile.read_bytes(),t.disk.read_bytes())
            else:self.assertFalse((t.case/'prometheus-restore.checked.json').exists())
    def test_original(self):self.control('')
    def test_lost_ack_spent_before_write(self):self.control('lost-ack')
    def test_recovery_write(self):self.control('recovery-write')
    def test_generated_rule_config(self):self.control('foreign-config')
    def test_login_redirect_not_a_denial(self):self.control('redirect-denial')
    def test_shifted_history(self):self.control('shift-history')
    def test_foreign_verified_subject(self):self.control('wrong-subject')

if __name__=='__main__':
    os.umask(0o077);unittest.main()

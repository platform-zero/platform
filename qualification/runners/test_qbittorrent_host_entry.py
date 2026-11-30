"""Run ONLY in the disposable patched source copy. No guest, product, IP or browser.

The adapter, gate, original producer/consumer, source cut, recovery comparisons,
UI driver and exclusive journals are real code. QEMU boots, Podman stdout,
/proc, file/HTTP reads, issuer/mail, Playwright DOM/CDP and age are local doubles.
Synthetic case files are temporary; do not export them as observations.
"""
import asyncio
import base64
from contextlib import contextmanager, ExitStack, redirect_stdout, chdir
from copy import deepcopy
import hashlib
import imaplib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import qbittorrent_host as h
from test_qbittorrent_fixture import RX, TX, NETWORK, container, PREFS, net

SUITE=Path(__file__).resolve().parents[1]; TOP=SUITE.parent
ENTRY=SUITE/'scripts/qualified-runner.py'; PHASES=h.f.PHASES
SITE='10000000-0000-4000-8000-000000000001'; SUBJECT='20000000-0000-4000-8000-000000000002'
sha=lambda b:hashlib.sha256(b).hexdigest()

def envelope():
    disk=bytearray(4096); disk[1024+0x78:1024+0x7e]=b'P0SITE'
    for offset,value,fmt in [(0x38,0xef53,'H'),(0x3a,1,'H'),(0x5c,4,'I'),(0x60,0x40,'I'),(0xe0,2,'I'),(4,4,'I')]:
        struct.pack_into('<'+fmt,disk,1024+offset,value)
    return bytes(disk)


class ApplianceIO:
    """Per-boot external machine. Only receiver bytes/history survive on its disk."""
    def __init__(self,actor,phase,disk,nonce,policy,ca,fault):
        self.a=actor; self.ops=object.__new__(actor.Local); self.ops.phase=phase; self.ops.cookie={}; self.ops.secret='c'*64
        self.ops.image=h.IMAGE; self.ops.site=dict(siteId=SITE,policySha256=policy,leafDerSha256='b'*64,
            site=dict(disposable=True,schemaVersion=1,ownerLogin='labowner',ownerEmail='labowner@p0.invalid',subject=SUBJECT,caSha256=sha(ca)))
        self.ops.boot=SITE[:-1]+str(PHASES.index(phase)+4); self.nonce=nonce; self.fault=fault; self.disk=disk
        self.peer=False; self.removed=False; self.mutations=[]; self.row=None; self.received=None; self.src=None; self.seedrow=None; self.peers={}
        if phase!='first-use':
            saved=json.loads(disk.read_bytes()[4096:]); self.received=base64.b64decode(saved['file']); self.row=saved['row']

    def pod(self,*args,**kw):
        a=self.a
        if args[:3]==('inspect','--type','container'):
            peer=args[3] in (a.TX,TX); assert peer or args[3] in (a.RX,RX)
            doc=container(peer); doc['Image']=h.IMAGE
            if not peer: doc['NetworkSettings']['Networks'][h.f.WEB]={'NetworkID':'f'*64,'IPAddress':'10.7.0.2'}
            if peer: assert self.peer and not self.removed
            if peer and getattr(self,'stopped',False): doc['State']={'Pid':0,'Running':False}
            return json.dumps([doc])
        if args[:2]==('network','inspect'):return json.dumps([{'name':a.NET,'id':NETWORK,'internal':True}])
        if args[0]=='ps':return '\n'.join([RX]+([TX] if self.peer and not self.removed else []))
        if args[:2]==('container','exists'):return (0 if self.peer and not self.removed else 1,b'')
        assert self.ops.phase=='first-use'; self.mutations.append(args[0])
        if args[0]=='run':
            assert '--pull=never' in args and '--network='+a.NET in args and h.IMAGE in args
            self.src=(a.SCRATCH/'downloads'/a.NAME).read_bytes(); self.peer=True
            return 'd'*64 if self.fault=='foreign-start' else TX
        assert args[-1]==TX
        if args[0]=='stop':self.stopped=True;return TX
        assert args[0]=='rm' and self.stopped; self.removed=self.fault!='not-fenced'; return TX

    def http(self,who,path,method='GET',body=None,content=None):
        a=self.a
        if path=='app/version':return 403,b'',[]
        if path=='auth/login':return 204,b'',[('Set-Cookie','QBT_SID_8080='+'a'*32+';')]
        assert who in self.ops.cookie
        if method=='POST':
            assert self.ops.phase=='first-use'; self.mutations.append(path)
            if path=='torrents/add':
                torrent=body.split(b'\r\n\r\n',1)[1].split(b'\r\n--')[0]; info,_=h.f.native.parse_torrent(torrent,piece=hashlib.sha1(self.src).digest());
                r=dict(hash=info,name=a.NAME,size=a.SIZE,added_on=941,progress=int(who==a.TX),downloaded=0,downloaded_session=0)
                if who==a.TX:self.seedrow=r
                else:self.row=r
            else:
                assert path=='torrents/addPeers' and self.seedrow and b'10.0.0.3%3A6881' in body
                self.received=self.src; self.peers={'10.0.0.3:6881':{'downloaded':len(self.received)}}
                self.row.update(progress=1,downloaded=len(self.received)); self.disk.write_bytes(envelope()+json.dumps(dict(row=self.row,file=base64.b64encode(self.received).decode())).encode())
            return 200,b'Ok.',[]
        if path=='app/preferences':obj=PREFS
        elif path.startswith('sync/torrentPeers?hash='):obj={'peers':self.peers}
        elif path.startswith('torrents/trackers?hash='):obj=[]
        else:
            assert path.startswith('torrents/info?hashes=');row=self.row if who==a.RX else self.seedrow
            obj=[row] if row and row['hash']==path.split('=')[1] else []
        return 200,json.dumps(obj).encode(),[]

    @contextmanager
    def external(self,base):
        a=self.a; original_create=self.ops.create
        def create(payload):
            # Real scratch construction + create argv, translated temp directory and UID only.
            with patch.object(a,'SCRATCH',base/'seed'), patch('os.chown'):
                return original_create(payload)
        def reads(path,limit):
            if path.name=='qbt-native-qbt-pbkdf-salt':return bytes(32)
            if path==Path('/usr/share/p0/site-templates/qbittorrent-qbittorrent.conf'):return b'\n'.join([b'[LegalNotice]',b'Accepted={{p0:policy:qbt-legal}}',rb'WebUI\Username={{p0:policy:owner-login}}',rb'WebUI\Password_PBKDF2="{{p0:qbt-pbkdf:qbt-native}}"',rb'Session\DHTEnabled=false',rb'Session\PeXEnabled=false',rb'Session\LSDEnabled=false',rb'Connection\UPnP=false',rb'WebUI\HostHeaderValidation=true',rb'WebUI\ServerDomains="qbittorrent;qbittorrent.p0.home.arpa;qbittorrent-native.p0.home.arpa"',b''])
            assert path.name==a.NAME and limit==a.SIZE
            if path.is_relative_to(a.SCRATCH):return self.src
            assert path.is_relative_to(a.SITE); return b'x'*a.SIZE if (self.fault=='wrong-file' or (self.fault=='restore-bytes' and self.ops.phase=='restore')) else self.received
        with ExitStack() as stack:
            def p(obj,name,val):stack.enter_context(patch.object(obj,name,val))
            if self.fault=='digest-only':
                original_file=self.ops.file
                p(self.ops,'file',lambda who:dict(cid=RX,path='/downloads/'+a.NAME,sha256=sha(self.received)) if who==a.RX else original_file(who))
            p(a,'pod',self.pod); p(a,'readfile',reads);p(self.ops,'create',create);p(self.ops,'http',self.http)
            p(self.ops,'directory',lambda:dict(cid=RX,path='/downloads',entries=[] if self.received is None else [a.NAME]))
            rl=os.readlink; p(os,'readlink',lambda path,*args,**kw: {'/proc/31/ns/net':'net:[331]','/proc/32/ns/net':'net:[332]'}.get(path) or rl(path,*args,**kw))
            # Keep test doubles private to this module; never intercept host commands globally.
            def check_output(cmd,timeout,**kw):
                if cmd[0]=='systemctl':return b''
                assert cmd==['/usr/libexec/p0/site-password','qbt-pbkdf'] and len(kw['input'])==48
                return b'@ByteArray('+base64.b64encode(bytes(16))+b':'+base64.b64encode(bytes(64))+b')'
            p(a,'subprocess',SimpleNamespace(check_output=check_output))
            p(a,'shutil',SimpleNamespace(rmtree=lambda path:shutil.rmtree(base/'seed') if path==a.SCRATCH else self.fail()))
            exists=os.path.lexists; p(a,'os',SimpleNamespace(readlink=os.readlink,chown=lambda *v:None,path=SimpleNamespace(lexists=lambda path:exists(base/'seed') if path==a.SCRATCH else exists(path))))
            yield

    def fail(self):raise AssertionError('unexpected external operation')


class Entry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca=subprocess.check_output(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout','/dev/null','-subj','/CN=offline-test','-addext','basicConstraints=critical,CA:TRUE'],stderr=subprocess.DEVNULL)

    def vm_processes(self,g,case_root,external,profile,seen,fault):
        # Replace Popen at the QEMU / isolated namespace executable boundary,
        # not cycle/run_phase/observe or the conditional request/reply callbacks.
        control=self; root=case_root/'vm'; phase=None; ops=None; guest=None
        class Child:
            def __init__(self,rc=None):self.returncode=rc
            def __enter__(self):return self
            def __exit__(self,*exc):
                if hasattr(self,'task'):
                    self.task.join(6);control.assertFalse(self.task.is_alive())
                    if self.errors and not fault:raise self.errors[0]
            def poll(self):return self.returncode
            def wait(self,timeout):control.assertIsNotNone(self.returncode);return self.returncode
        def popen(argv,**kw):
            nonlocal phase,ops,guest
            if argv[0]=='qemu-system-x86_64':
                phase=kw['cwd'].name; seen.append(phase);stage=root/phase
                disk=root/('restored.raw' if phase=='restore' else 'site.raw')
                self.assertIn('if=virtio,format=raw,file='+str(disk),argv); self.assertEqual(argv[argv.index('-nic')+1],'none')
                self.assertIn('virtserialport,bus=browser_bus.0,chardev=qbt,name=p0.disposable.qbt',argv)
                creds={arg.split(':',1)[1].split('=',1)[0]:base64.b64decode(arg.split(':',1)[1].split('=',1)[1]) for arg in argv if arg.startswith('type=11,value=io.systemd.credential.binary:')}
                self.assertEqual(creds['p0-qbt-actor'],(TOP/'image/tests/qbittorrent-actor.py').read_bytes());self.assertEqual('p0-commission-v1' in creds,phase=='first-use')
                self.assertIn('qbittorrent-mail' if phase=='first-use' else 'qbittorrent',creds['systemd.extra-unit.p0-cold-observe.service'].decode())
                nonce=sha((case_root/(phase+'-intent.json')).read_bytes());ops=ApplianceIO(h.actor,phase,disk,nonce,sha(profile.read_bytes()),self.ca,fault)
                guest=Child(); guest.stdout=io.BytesIO(g['INIT_READY']+b'\nUnmounted var-lib-p0.mount /var/lib/p0.\nSystem Power Off\n');guest.errors=[]
                sock=socket.socket(socket.AF_UNIX);sock.bind(str(stage/'qbt.sock'));sock.listen(1);sock.settimeout(5)
                def run_guest():
                    try:
                        with sock, sock.accept()[0] as peer,peer.makefile('rwb') as stream,ops.external(stage):
                            peer.settimeout(5); h.actor.guest(ops.ops,h.actor.Wire(stream),phase)
                    except Exception as exc:guest.errors.append(exc)
                guest.task=threading.Thread(target=run_guest);guest.task.start();return guest
            self.assertEqual(argv[0],'unshare');self.assertIn('--qbittorrent',argv);self.assertEqual('--owner-delivery' in argv,phase=='first-use')
            self.assertEqual(argv[argv.index('--cycle-phase')+1:argv.index('--cycle-phase')+4],[str(root),phase,sha(profile.read_bytes())]);self.assertIn(str(g['RUNNER']),argv)
            if phase!='first-use':self.assertFalse(ops.mutations)
            self.ui(g,ops,SimpleNamespace(root=case_root),phase,external,argv[argv.index('/usr/bin/python3',argv.index('--qbittorrent')):])
            if fault=='change-cut' and phase=='reboot':self.cut_disk=root/'site.raw'
            return Child(0)
        def powerdown(qmp):self.assertEqual(qmp,root/phase/'qmp.sock');guest.returncode=0
        return SimpleNamespace(Popen=popen,DEVNULL=subprocess.DEVNULL,PIPE=subprocess.PIPE,TimeoutExpired=subprocess.TimeoutExpired,SubprocessError=subprocess.SubprocessError),powerdown

    def ui(self,tr,ops,case,phase,external,command_argv):
        root=case.root/'vm'; stage=root/phase; id=h.module('identity',tr['RUNNER']); q=runpy.run_path(str(SUITE/'runners/qbittorrent_guest_ui.py')); svc=q['exercise'].__globals__
        # Original identity/CA are independently projected by the named observer. Use
        # the existing identity runner to WRITE its own first-use and later results.
        key=root/'keycloak'; site=ops.ops.site; cert=self.ca
        install=phase=='first-use'
        async def connect(*unused):
            rx=asyncio.StreamReader()
            fields=([b'1'*64] if install else [])+[SITE.encode(),site['policySha256'].encode(),b'b'*64,SUBJECT.encode(),cert]
            frames=[(tr['HANDOFF'][phase],b'\n'.join(fields)),(b'P',b'\n'.join([b'b'*64,b'e'*64,b'c'*64,cert]))]
            if install:frames.append((b'A',b'3'*64+b'\n'+sha(b'offline-leaf').encode()+b'\n'+cert))
            for op,data in frames:rx.feed_data(tr['HEADER'].pack(op,0,len(data))+data)
            return rx,SimpleNamespace(close=lambda:None,wait_closed=lambda:asyncio.sleep(0))
        async def server(fn,host,port,**kw):
            class Server:
                sockets=[SimpleNamespace(getsockname=lambda:(host,port))]
                async def __aenter__(self):return self
                async def __aexit__(self,*exc):pass
                def close(self):pass
                async def wait_closed(self):pass
            return Server()
        def native_get(_,endpoint,bearer=None):
            if endpoint==id.DISCOVERY:return 200,json.dumps(dict(issuer=id.ISSUER,authorization_endpoint=id.OIDC+'auth',token_endpoint=id.OIDC+'token',userinfo_endpoint=id.USERINFO)).encode()
            return (200,json.dumps(dict(sub=SUBJECT,preferred_username='labowner',email='labowner@p0.invalid')).encode()) if bearer else (401,b'')
        class Inbox:
            def __init__(self,*a,**kw):self.search=0;self.sock=self
            def getpeercert(self,binary_form=False):return b'offline-leaf' if binary_form else {'subjectAltName':[('DNS','mail')]}
            def login(self,*args):return 'OK',[]
            def select(self,*args,**kw):return 'OK',[]
            def logout(self):pass
            def uid(self,cmd,*args):
                if cmd=='search':self.search+=1;return 'OK',[b'' if self.search==1 else b'1']
                claim=dict(iss=id.ISSUER,sub=SUBJECT,typ='verify-email',eml='labowner@p0.invalid');enc=base64.urlsafe_b64encode(json.dumps(claim).encode()).decode().rstrip('=')
                msg=('From: p0verify@p0.home.arpa\nTo: labowner@p0.invalid\n\n'+id.ISSUER+'/login-actions/action-token?key=x.'+enc+'.x').encode()
                return ('OK',[b'1 (RFC822.SIZE '+str(len(msg)).encode()+b')']) if args[-1]=='(RFC822.SIZE)' else ('OK',[(None,msg)])
        @contextmanager
        def browser_pipe(_module,_browser,mode):
            packets=iter([{'untrusted':True}] if mode=='untrusted' else
                ([{'seed':'A'*32},{'verificationPrompt':True}] if phase=='first-use' else [{'otpPrompt':True}])+[dict(bearer='dummy-bearer-for-read',ownerUi='rendered',anonymousUi='denied')]);yield SimpleNamespace(send=lambda v:None,receive=lambda timeout:next(packets))
        def command(*cmd):return b'[{"ifname":"lo","flags":["LOOPBACK","UP"]}]' if cmd[0].endswith('/ip') else b''
        @contextmanager
        def browser_driver(identity,script,module,browser,mode):
            # Real guest_qbittorrent and issuer driver; only Playwright's external page/CDP is doubled.
            self.assertEqual(script.name,'qbittorrent_driver.cjs')
            with subprocess.Popen(['node',str(SUITE/'runners/test_qbittorrent_page_double.cjs')],stdin=subprocess.PIPE,stdout=subprocess.PIPE) as proc:
                try:
                    pipe=id.BrowserPipe(proc);pipe.send(dict(subject=SITE if ops.fault=='wrong-owner' else SUBJECT,local=ops.ops.secret,row=ops.row,progress='100%'));yield pipe
                    proc.stdin.close();self.assertEqual(proc.wait(timeout=5),0)
                finally:
                    if proc.poll() is None:proc.kill()
        async def spawn(*argv,**kw):
            if str(tr['RUNNER']) in argv:
                self.assertEqual('--verify-owner-delivery' in argv,install)
                with id.fixture(key) as fd:id.execute(key,fd,phase,external.browser,external.sha,external.module,[''],True,install)
            else:
                cut=argv.index(str(SUITE/'runners/qbittorrent_guest_ui.py')); root_arg,phase_arg,b,m,d,i=argv[cut+1:]
                self.assertEqual(i,tr['RUNNER_SHA256']);self.assertEqual(phase_arg,phase)
                with chdir(stage):q['exercise'](Path(root_arg),phase_arg,Path(b),Path(m),d,id)
            return SimpleNamespace(wait=lambda:asyncio.sleep(0,result=0))
        with ExitStack() as dbl:
            def p(obj,k,v): dbl.enter_context(patch.object(obj,k,v))
            p(id,'native_get',native_get);p(id,'local_command',command);p(id,'trust_context',lambda path:object());p(id,'browser_pipe',browser_pipe);p(imaplib,'IMAP4_SSL',Inbox)
            p(svc['relay'],'driver',browser_driver);p(svc['relay'],'relay_trust',lambda ident,tmp,endpoints,authorities:{k:(tmp/k,None) for k in authorities})
            dbl.enter_context(patch.dict(svc['s'],wait_new_totp_step=lambda:None));p(asyncio,'start_server',server);p(asyncio,'create_subprocess_exec',spawn)
            dbl.enter_context(patch.dict(tr,connect=connect,FIXTURE_ALIAS=stage/'short',namespace_setup=lambda *args:None,quiet=lambda *args,**kw:None))
            asyncio.run(tr['isolated'](stage,'offline-netns',external.browser,2,10,command_argv,custody_root=root,phase=phase,policy_sha=site['policySha256'],owner_delivery=install,qbittorrent=True))

    def run_case(self,base,fault=None):
        row,=[r for r in json.loads((SUITE/'cases/manifest.json').read_text())['cases'] if r['serviceId']=='qbittorrent' and r['variant']=='BROWSER'];files=sorted({row['runner'],row['adapter'],*row['runnerFiles']})
        pins=''.join(f'{n}\t{sha((SUITE/n).read_bytes())}\n' for n in files)
        if 'runners/qbittorrent_host.py' not in row['runnerFiles']:self.skipTest('requires the applied proposal in disposable source')
        browser=base/'browser';browser.write_bytes(b'\x7fELF offline');browser.chmod(0o700);module=base/'node_modules/playwright';module.mkdir(parents=True);core=module.with_name('playwright-core');core.mkdir()
        for p in (module,core):(p/'package.json').write_text('{}')
        image=base/'root';image.write_bytes(b'synthetic media');image.chmod(0o400);case_root=base/'c';profile=base/'profile'
        # An inert profile parser input, never injected into any guest.
        profile.write_bytes(h.PROFILE+b'\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=accept-notice\nowner-mail=private-delivery\nqbt-fixture=temporary-private-original-v1\nOffline parser fixture only\n')
        external=SimpleNamespace(browser=browser,module=module,sha=sha(browser.read_bytes()))
        argv=['--execute-appliance-browser',h.f.KEY,sha((SUITE/'cases/manifest.json').read_bytes()),sha(pins.encode()),str(image),sha(image.read_bytes()),str(case_root),str(browser),external.sha,str(module),str(profile),'--use-owner-qbt-profile']
        real_run=runpy.run_path; runner=real_run(str(ENTRY)); seen=[]
        def inject(path,*aa,**kw):
            code=real_run(path,*aa,**kw);name=Path(path).name
            if name=='appliance_keycloak_case.py':
                # Synthetic artifact inventory for external Chromium & disk capacity, NOT a replacement case gate.
                g=code['execute'].__globals__;g['PW_TREE']=code['playwright_tree'](module);g['shutil']=SimpleNamespace(disk_usage=lambda root:SimpleNamespace(free=2**40))
            elif name=='test-private-browser-transport.py':
                g=code['launch'].__globals__
                proc,powerdown=self.vm_processes(g,case_root,external,profile,seen,fault)
                (base/'OVMF_VARS_4M.fd').write_bytes(b'offline vars')
                def blank(root,size):
                    disk=root/'site.raw';g['private_file'](disk,envelope());return disk,SITE
                def quiet(cmd,*a,**kw):
                    if cmd[0]=='qemu-img':return b'{"format":"qcow2","format-specific":{"data":{}}}'
                    if cmd[0]=='age-keygen':return b'age1'+b'q'*58
                    raise AssertionError('unexpected external command')
                def cold(argv,msg,timeout):
                    api=real_run(str(TOP/'image/cold-site.py'));api['backup'].__globals__['age']=lambda args,source,target,**kw:os.write(target,os.read(source,2**20))
                    if argv[0]=='backup':
                        if fault=='change-cut':
                            with self.cut_disk.open('ab') as fp:fp.write(b'altered')
                        self.assertEqual(argv[-2],'--expected-source-sha256');api['backup'](*argv[1:4],expected_source=argv[-1])
                    else:
                        key=argv[2];key.touch(mode=0o600);api['restore'](*argv[1:])
                g.update(subprocess=proc,powerdown=powerdown,FIRMWARE=base,new_site=blank,quiet=quiet,fsck=lambda _:None,cold_command=cold)
            return code
        with patch.object(runpy,'run_path',inject),redirect_stdout(io.StringIO()):
            if fault:
                with self.assertRaises(Exception):runner['appliance_browser'](argv)
                self.assertFalse((case_root/'restore-result.json').exists());self.assertTrue((case_root/'stopped.json').exists())
            else:
                try:runner['appliance_browser'](argv)
                except Exception as exc:
                    if exc.__context__:raise exc.__context__
                    raise
                self.assertEqual(seen,list(PHASES)); restored=h.f.a.decoded(case_root/'restore-result.json');self.assertEqual(restored['sourceInstallSha256'],sha((case_root/'install-result.json').read_bytes()));self.assertIn('originalTransferFenceSha256',restored)
        return seen,case_root

    def test_profile_opt_in_is_not_consent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); terms=root/'terms';terms.write_text('Synthetic parser input only\n');profile=root/'profile'
            tool=TOP/'image/commission-policy.py'
            if '--qbittorrent-private-peer' not in tool.read_text():self.skipTest('requires proposal')
            subprocess.run([sys.executable,'-IB',tool,'--owner-login','labowner','--owner-email','labowner@p0.invalid',
                '--private-owner-mail','--planka-notice',terms,'--qbittorrent-private-peer',profile],check=True)
            raw=profile.read_bytes();self.assertTrue(raw.startswith(h.PROFILE+b'\n'));self.assertIn(b'qbittorrent=not-accepted\n',raw)
            with self.assertRaises(ValueError):h.policy(profile)
            # Exercise the guest validator without enrollment, root or a site.
            source=(TOP/'image/guest/site-commission.sh').read_text();validate=source[source.index('declare -A people'):source.index('has_site_history()')]
            for bad in [None, b'future', b'mixed']:
                data=raw if bad is None else raw.replace(h.PROFILE,b'P0-COMMISSION-X') if bad==b'future' else raw+b'wiki-member-a=visitor\n'
                profile.write_bytes(data)
                rc=subprocess.run(['bash','-c','set -eu; fail() { exit 1; }; '+validate+'\nvalidate "$1"; [[ $legal == false && $qbt_fixture == temporary-private-original-v1 ]]','offline',str(profile)]).returncode
                self.assertEqual(rc==0,bad is None)

    def test_original_and_cold_restore_through_manifest_entry(self):
        with tempfile.TemporaryDirectory(prefix='q',dir=TOP.parent) as root:self.run_case(Path(root))

    def test_corruption_and_unfenced_peer_stop_before_publication(self):
        for fault in ('foreign-start','digest-only','wrong-file','not-fenced','wrong-owner','change-cut','restore-bytes'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory(prefix='q',dir=TOP.parent) as root:
                phases,case=self.run_case(Path(root),fault)
                self.assertEqual(phases,list(PHASES) if fault=='restore-bytes' else ['first-use','reboot'] if fault=='change-cut' else ['first-use'])
                if fault=='restore-bytes':self.assertFalse((case/'qbt-restore-app-login-intent.json').exists())
                elif fault=='change-cut':self.assertFalse((case/'vm/site.age').exists())
                elif fault=='wrong-owner':self.assertFalse((case/'vm/first-use/qbt-local-attempt.json').exists())
                else:
                    self.assertFalse((case/'qbt-fence.json').exists())
                    last={'foreign-start':'seed-intent','wrong-file':'attach-intent','digest-only':'attach-intent','not-fenced':'stop-intent'}[fault]
                    self.assertTrue((case/h.f.slot(last)).is_file())

if __name__=='__main__':unittest.main()

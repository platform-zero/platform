"""Composed source test for the proposed host gate; run via check_element_composition.py.
No VM, product, network, real credentials or result import. Ephemeral ordinary files stand
in for the two guest disks. Browser requests/redirects originate in the Playwright double.
"""
import asyncio
from contextlib import contextmanager, nullcontext, redirect_stdout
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
import uuid
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
RUN=runpy.run_path
H=RUN(str(HERE/'guest_element_host.py'))
SHA=H['sha']; RECORD=H['record']; CASE=H['CASE']; ROLES=H['ROLES']; NAMES=H['NAMES']
CERT=b'-----BEGIN CERTIFICATE-----\nVEVTVA==\n-----END CERTIFICATE-----\n'

def worker():
    # Test-process-only substitution of external TLS/NSS/IMAP/clock I/O. BrowserPipe,
    # actual Node entry, enrollment, UI, host custody, native row parser remain real.
    class External:
        def __init__(self,elf,pin,pw): self.elf=elf
        @contextmanager
        def browser(self,site,cas):
            assert set(cas)=={'identity','caddy'} and len(site['origins'])==4
            relay=RUN(str(HERE/'guest_https_relay.py'));identity=H['module']('guest_keycloak_browser.py')
            with relay['driver'](identity,HERE/'guest_element_driver.cjs',HERE/'element_playwright_double.cjs',self.elf,'run') as pipe:yield pipe
        def inbox(self,ca,leaf,pw,a):return nullcontext(a['sub'])
        def link(self,box,a):
            assert box==a['sub'];return H['REG']['issuer']+'/login-actions/action-token?client_id=matrix-mas&key=offline'
        def otp(self,seed):return '123456'
    def loader(p,*args,**kw):
        v=RUN(p,*args,**kw)
        if Path(p).name=='guest_element_host.py':v['entry'].__globals__['External']=External
        return v
    adapter,*cmd=sys.argv[2:];sys.argv=[adapter,*cmd]
    with patch.object(runpy,'run_path',loader):RUN(adapter,run_name='__main__')


def model():
    return {'people':{name:{'i':i,'sub':str(uuid.uuid4()),'mas':str(uuid.uuid4()),'linked':False} for i,name in enumerate(NAMES)}}

def rows(d):
    kc=[];mas=[];provider=H['PROVIDER'];n=sum('0123456789ABCDEFGHJKMNPQRSTVWXYZ'.index(c)*32**i for i,c in enumerate(provider[::-1]));p=str(uuid.UUID(int=n))
    for login,a in d['people'].items():
        kc.append('\t'.join([a['sub'],login,login+'@p0.home.arpa','t',*(['t','0','1','1'] if a['linked'] else ['f','2','1','0'])]))
        if a['linked']:mas.append('\t'.join([login,a['sub'],p,a['mas'],'f']))
    return ('\n'.join(kc)+'\n--mas--\n'+''.join(x+'\n' for x in mas)).encode()

def run(base,fault=None):
    base.mkdir(mode=0o700); pw=base/'node_modules/playwright';core=pw.parent/'playwright-core'
    for p in (pw,core):p.mkdir(parents=True);(p/'package.json').write_text('{}')
    image=base/'image';image.write_bytes(b'no appliance');image.chmod(0o400);elf=base/'elf';elf.write_bytes(b'\x7fELFoffline only');elf.chmod(0o500)
    policy=base/'policy';H['save'](policy,b'P0-COMMISSION-ELEMENT1\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\nelement-member-a=chalkcreator\nelement-member-b=chalkmember\nelement-nonmember=chalkvisitor\nOffline notice.\n')
    site=str(uuid.uuid4());case=base/'c';phases=[];copied=[];touched=[]
    def new_site(work,_):
        src=work/'site.raw';src.write_bytes(RECORD(model()));return src,site
    def cold_copy(work,src,timeout):
        dst=work/'copy';shutil.copyfile(src,dst);copied.append(dst);return dst,tr['file_identity'](src),SHA(src.read_bytes())
    def boot(args,image,browser,work,disk,uuid_,commission,cmd,*,phase,custody_root,policy_sha):
        assert bool(commission)==(phase=='first-use') and uuid_==site and (disk in copied)==(phase=='restore');phases.append(phase)
        before=disk.read_bytes();d=json.loads(before)
        if fault=='wrong-link' and phase=='restore':
            d['people'][NAMES[1]]['mas']=str(uuid.uuid4());disk.write_bytes(RECORD(d))
        if fault=='wrong-event' and phase=='restore':
            d['event']='$replacement';disk.write_bytes(RECORD(d))
        if fault=='recovery-write' and phase=='restore':
            d['rogueJoin']=True;disk.write_bytes(RECORD(d))
        hand=('\n'.join([site,policy_sha,*[str(i)*64 for i in range(4)],*[a['sub'] for a in sorted(d['people'].values(),key=lambda a:a['i'])]])+'\n').encode()+CERT*2
        if commission:hand+=b''.join(str(i).encode()*64+b'\n' for i in range(7))+CERT
        # In-memory virtio peer providing only the selected static frame and the
        # three fixed native metadata reads. No sockets/listeners in this control.
        async def isolated():
            rx=asyncio.StreamReader();header=tr['HEADER'];packet=lambda op,b:header.pack(op,0,len(b))+b
            rx.feed_data(packet(b'E' if commission else b'G',hand));snap=[]
            class Tx:
                def write(self,b):
                    assert b==packet(b'L',b'');snap.append(1);rx.feed_data(packet(b'L',rows(json.loads(disk.read_bytes()))))
                async def drain(self):pass
                def close(self):pass
                async def wait_closed(self):pass
            async def connect(*a):return rx,Tx()
            @contextmanager
            def changes():
                real=asyncio.create_subprocess_exec
                async def proc(*argv,**kw):
                    assert list(argv[-len(cmd):])==cmd and cmd[0:2]==['/usr/bin/python3','-IB'];kw['env']['ELEMENT_DOUBLE_MODEL']=str(disk)
                    return await real(cmd[0],cmd[1],str(Path(__file__).resolve()),'--worker',*cmd[2:],**kw)
                class Server:
                    async def __aenter__(self):return self
                    async def __aexit__(self,*a):pass
                async def no_listen(*a,**kw):return Server()
                g=tr['isolated'].__globals__
                with patch.dict(g,{'connect':connect,'namespace_setup':lambda *a:None}),patch.object(asyncio,'start_server',no_listen),patch.object(asyncio,'create_subprocess_exec',proc):yield
            with changes():await tr['isolated'](work,None,browser,1,30,cmd,custody_root=custody_root,phase=phase,policy_sha=policy_sha,element=True)
            assert len(snap)==3
        asyncio.run(isolated());after=disk.read_bytes();d=json.loads(after)
        assert (fault=='wrong-event' or d['event']=='$original') and d['joined']==['@'+name+':matrix.p0.home.arpa' for name in NAMES[:2]] and all(a['linked'] and a['hasKey'] for a in d['people'].values())
        if not commission and not fault:assert before==after
    def loader(p,*a,**kw):
        nonlocal tr
        v=RUN(p,*a,**kw);name=Path(p).name
        if name=='appliance_keycloak_case.py':
            g=v['execute'].__globals__;g['PW_TREE']=v['playwright_tree'](pw) # external distribution is the synthetic tree
        elif name=='test-private-browser-transport.py':
            tr=v;g=v['launch'].__globals__;write=v['private_file']
            def discard_verified(path,data):write(path,SHA(data).encode() if path.name=='verified.json' else data)
            g.update(new_site=new_site,run_phase=boot,cold_copy=cold_copy,standalone_image=lambda _:None,private_file=discard_verified)
        elif name=='cold-site.py':
            # External disk format/VM lease only; retain real lifecycle ordering and identity comparisons.
            v['opened']=lambda p,flags:os.fdopen(os.open(p,flags),'rb');v['check_file']=v['check_site']=lambda f:None
            @contextmanager
            def lease(f):
                import fcntl
                fd=f.fileno();fcntl.fcntl(fd,fcntl.F_SETLEASE,fcntl.F_WRLCK)
                try:yield
                finally:fcntl.fcntl(fd,fcntl.F_SETLEASE,fcntl.F_UNLCK)
            v['cold_lease']=lease
        return v
    tr=None;gate=RUN(str(ROOT/'qualification/scripts/qualified-runner.py'));manifest=ROOT/'qualification/cases/manifest.json';raw=manifest.read_bytes();row=next(r for r in json.loads(raw)['cases'] if r.get('adapter')=='runners/element-browser.py');paths=sorted({row['runner'],row['adapter'],*row['runnerFiles']});closure=SHA(''.join(n+'\t'+SHA((manifest.parents[1]/n).read_bytes())+'\n' for n in paths).encode())
    def sink(path,obj):
        # Never produce an appliance receipt, even temporarily. Retain only opaque
        # hash bytes for lifecycle records; only the worker's case intent needs JSON.
        val=RECORD(obj);b=val if path.name=='case-intent.json' else SHA(val).encode();H['save'](path,b);touched.append(path.name);return SHA(b)
    import signal
    old=signal.getsignal(signal.SIGTERM)
    try:
        with patch.object(runpy,'run_path',loader),patch.dict(gate['appliance_browser'].__globals__,{'save':sink}),redirect_stdout(io.StringIO()):
            gate['appliance_browser'](['--execute-appliance-browser',CASE,SHA(raw),closure,str(image),SHA(image.read_bytes()),str(case),str(elf),SHA(elf.read_bytes()),str(pw),str(policy),'--original-element-policy'])
    except Exception:
        if fault is None:raise
        assert phases==['first-use','reboot','restore'] and 'restore-result.json' not in touched and 'stopped.json' in touched;return
    finally:signal.signal(signal.SIGTERM,old)
    assert fault is None and phases==['first-use','reboot','restore'] and 'restore-result.json' in touched
    pub=json.loads((case/'vm/element/actor-projection').read_bytes());assert len({a['device'] for a in pub.values()})==3 and len({a['keyPin'] for a in pub.values()})==3

if __name__=='__main__':
    if sys.argv[1:]==[]:
        with tempfile.TemporaryDirectory(prefix='.el-',dir=Path.cwd()) as tmp:
            for i,fault in enumerate((None,'wrong-link','wrong-event','recovery-write')):run(Path(tmp)/str(i),fault)
        print('Element host path: three phases; foreign MAS account, replaced event and recovery join refused (external I/O doubles only).')
    elif sys.argv[1]=='--worker':worker()
    else:raise SystemExit(2)

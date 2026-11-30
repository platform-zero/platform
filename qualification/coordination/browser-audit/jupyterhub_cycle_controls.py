"""Offline integration in the jointly staged proposed tree. No appliance entry can dispatch a VM.
Doubles: host resources, firmware/virtio, TLS/NSS/IMAP, browser process's external page API,
and ext4 I/O. The host cycle, worker, IPC, JS phase, SQLite queries and predecessor are real.
"""
import base64
from contextlib import nullcontext, closing, redirect_stdout, asynccontextmanager
import asyncio
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import sqlite3
import sys
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3];R=ROOT/'qualification/runners';I=ROOT/'image';HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(I))
load=runpy.run_path
T=load(str(I/'test-private-browser-transport.py')); A=load(str(R/'appliance_keycloak_case.py')); C=load(str(I/'cold-site.py'))
W=load(str(R/'guest_jupyterhub_worker.py'));P=W['P']; G=T['cycle'].__globals__
uid=lambda i:f'00000000-0000-4000-8000-{i:012d}'
CERT=b'-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----\n' # intentionally not a certificate
PROFILE=b'P0-COMMISSION-HUB1\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\nhub-roster=disposable-fixed-two-plus-unallocated\nOffline parser fixture only.\n'

def handoff(phase):
    lines=[uid(7),P.sha(PROFILE),*['abcdef'[i]*64 for i in range(3)],*[uid(i) for i in (1,2,3)]]
    raw=('\n'.join(lines)+'\n').encode()+CERT*2
    if phase=='install':raw+=(''.join('%064x\n'%n for n in range(20,30))).encode()+CERT
    return raw

class Volumes:
    def __init__(self, disk):
        obj=P.decode(disk.read_bytes());self.name=obj['name'];self.files={(2,'site-id'):(uid(7)+'\n').encode(),(2,'commission.policy'):PROFILE,
            (4,'.p0-hub-state'):b'stopped\n',(5,'.p0-hub-state'):b'stopped\n',(7,self.name):P.pack(obj['doc'])}
        with closing(sqlite3.connect(':memory:')) as db:
            db.executescript('CREATE TABLE users(id INTEGER PRIMARY KEY,name TEXT,admin INTEGER); CREATE TABLE spawners(user_id INTEGER,name TEXT,server_id INTEGER);')
            db.executemany('INSERT INTO users VALUES(?,?,0)',enumerate(P.ROLES,1));db.executemany("INSERT INTO spawners VALUES(?,'',NULL)",[(1,),(2,)]);self.files[6,'hub.sqlite']=db.serialize()
    def dir(self,i,n):return {(2,'volumes'):3,(3,'alice'):4,(3,'bob'):5,(3,'hub'):6,(4,'work'):7,(5,'work'):8}[i,n]
    def stamp(self,i,n):return [i,1,'0x01:00',len(self.files[i,n])]
    def entries(self,i):return {n:(30,0o100600,len(b)) for (j,n),b in self.files.items() if i==j}|({'cookie-secret':(31,0o100600,65)} if i==6 else {})
    def file(self,i,n,limit):data=self.files[i,n];assert 0<len(data)<=limit;return data

class HubCycle(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.tmp=d=Path(tmp.name);self.case_root=d/'case';self.work=w=self.case_root/'vm'
        self.profile=d/'policy';self.profile.write_bytes(PROFILE);self.image=d/'image-marker';self.image.write_bytes(b'not an image');self.browser=d/'browser-marker';self.browser.touch();self.module=d/'node_modules/playwright';self.module.mkdir(parents=True)
        # The page double, not a real Playwright install. No Chromium process, JS eval or socket.
        shutil.copyfile(HERE/'jupyterhub_page_double.cjs',self.module/'index.js')
        suite=R.parent; manifest=suite/'cases/manifest.json'; raw=manifest.read_bytes()
        row,=[r for r in json.loads(raw)['applianceCases'] if r['serviceId']=='jupyterhub']
        closure=''.join(n+'\t'+P.sha((suite/n).read_bytes())+'\n' for n in sorted({row['runner'],row['adapter'],*row['runnerFiles']}))
        self.argv=['--check-appliance-browser',P.CASE,P.sha(raw),P.sha(closure.encode()),str(self.image),T['digest'](self.image),str(self.case_root),str(self.browser),'a'*64,str(self.module),str(self.profile),'--no-effects']
        self.gate=load(str(suite/'scripts/qualified-runner.py'))
        adapter,b,selected,paths,verify,check=self.gate['appliance_browser_definition'](self.argv)
        self.assertTrue(check and adapter==R/'guest_jupyterhub_worker.py' and selected==row and os.access(adapter,os.X_OK));verify()
        self.assertTrue(all(T['digest'](I/n)==pin for n,pin in A['HOST_CODE'].items()))
        b=dict(b,policySha256=P.sha(T['policy'](self.profile,hub=True)))
        def save(f,obj):raw=P.pack(obj);P.save(f,raw);return P.sha(raw)
        self.case=A['Case'](self.case_root,b,row,verify,save,{**C,'check_site':lambda fd:None});self.case.claim()
        w.mkdir(mode=0o700);self.disk=w/'site.raw';self.disk.write_bytes(b'offline empty marker')
        self.args=NS(run=w,playwright_module=self.module,chromium_sha256='a'*64,planka_notice=self.profile,hub=True,searxng=False,wikijs=False,private_owner_mail=False,account_ui_readback=False,cold_seconds=1)
        self.visits=[];self.observations=[]

    def boot_double(self,args,image,browser,phase_dir,disk,uuid,commission,cmd,*,phase,custody_root,policy_sha):
        p=cmd[3];self.visits.append(p);self.assertEqual(cmd[:3],['/usr/bin/python3','-IB',str(R/'guest_jupyterhub_worker.py')]);self.assertEqual(commission,PROFILE if p=='install' else None)
        # Set up an external *target* document store for this browser. Recovery never saves it.
        doc=phase_dir/'document'; before=None if p=='install' else disk.read_bytes()
        if before:doc.write_bytes(before)
        g=W['worker'].__globals__;real=g['helper'];identity=real('guest_keycloak_browser.py');relay=real('guest_https_relay.py');mail=real('guest_owner_mail.py')
        identity.bind_namespace=lambda:None;identity.isolated_environment=lambda d:nullcontext([]);identity.empty_nss=lambda dbs:None;identity.issuer_discovery=lambda trust:None
        relay.admit_browser=lambda *a:None;relay.relay_trust=lambda *a:{'identity':(self.tmp/'public',None)}
        mail._inbox=lambda ca,leaf,pw,recipient:nullcontext(recipient)
        def delivery(email,seconds,parse):
            i=P.ROLES.index(email.split('@')[0])+1;claim={'iss':mail.ISSUER,'sub':uid(i),'typ':'verify-email','eml':email};token=base64.urlsafe_b64encode(P.pack(claim)).rstrip(b'=').decode()
            return parse((f'From: {mail.SENDER}\nTo: {email}\n\n'+mail.ISSUER+'/login-actions/action-token?client_id=p0v3-edge&key=x.'+token+'.x\n').encode())
        mail._await_link=delivery
        def doubles(name):return {'guest_keycloak_browser.py':identity,'guest_https_relay.py':relay,'guest_owner_mail.py':mail}.get(name) or real(name)
        async def relay_boundary():
            # Exercise the production isolated() selector and framing. Only OS
            # namespace, virtio/loopback listeners and exec of the outer worker are doubled.
            class Bridge:
                def __init__(self,*args):self.failure=asyncio.Future()
                async def receive(self):await asyncio.Future()
                async def accept(self,*args):raise AssertionError('unexpected real stream')
                async def close(self):self.failure.cancel()
            @asynccontextmanager
            async def server():yield None
            async def listen(*args,**kw):return server()
            async def connect(*args):return object(),object()
            async def frame(rx):return (b'J' if p=='install' else b'K',0,handoff(p))
            async def spawn(*argv,**kwargs):
                self.assertEqual(list(argv[-len(cmd):]),cmd)
                class Proc:
                    returncode=None
                    async def communicate(inner,payload):
                        with patch.dict(g,helper=doubles,time=NS(time=lambda:0)),patch.object(sys,'stdin',NS(buffer=io.BytesIO(payload))),patch.dict(os.environ,HUB_DOUBLE_DOC=str(doc),HUB_DOUBLE_PHASE=p):
                            W['worker'](p,Path(cmd[4]),cmd[5],Path(cmd[6]),Path(cmd[7]),cmd[8],cmd[9])
                        inner.returncode=0;return None,None
                return Proc()
            with patch.dict(G,namespace_setup=lambda *a:None,runner_env=lambda *a:{},connect=connect,frame=frame,Bridge=Bridge),patch.object(asyncio,'start_server',listen),patch.object(asyncio,'create_subprocess_exec',spawn):
                await T['isolated'](phase_dir,'test',browser,5,10,cmd,phase=phase,custody_root=custody_root,policy_sha=policy_sha,hub=True)
        asyncio.run(relay_boundary())
        if p=='install':disk.write_bytes(doc.read_bytes())
        else:self.assertEqual(doc.read_bytes(),before)

    def cycle(self,corrupt_import=False):
        def copy(w,s,timeout):
            dest=w/'separate-marker';shutil.copyfile(s,dest)
            if corrupt_import:
                # A different file with an identical visible cell must not trigger a recovery login.
                obj=P.decode(dest.read_bytes());obj['doc']['metadata']={'modified':True};dest.write_bytes(P.pack(obj))
            return dest,T['file_identity'](s),T['digest'](s)
        def loader(path,*args,**kwargs):
            mod=load(path,*args,**kwargs)
            if Path(path).name=='guest_jupyterhub_projection.py':
                def disk_state(disk,uuid,site,obs,check):
                    self.observations.append(disk);return mod['cold']['observe'](Volumes(disk),site,obs)
                mod['cold']['disk_state']=disk_state
            return mod
        with patch.dict(G,runpy=NS(run_path=loader),cold_copy=copy,run_phase=self.boot_double),redirect_stdout(io.StringIO()):
            T['cycle'](self.args,self.image,self.browser,self.work,self.disk,uid(9),PROFILE,case=self.case)

    def test_three_phases_and_predecessor(self):
        self.cycle();self.assertEqual(self.visits,list(P.PHASES));self.assertEqual(self.observations,[self.disk]*3+[self.work/'separate-marker']*2)
        c=self.case;kwargs=dict(phase='restore',case_result_sha256=c.records['restore-result.json'],install_result_sha256=c.records['install-result.json'],expected_site_sha256=c.original)
        # Read independently through the Notebook consumer's public pinned API.
        got=P.predecessor(self.case_root,**kwargs);self.assertEqual(got['notebookSha256'],P.sha(P.pack(P.decode(self.disk.read_bytes())['doc'])))
        for key in ('case_result_sha256','install_result_sha256','expected_site_sha256'):
            with self.assertRaises(ValueError):P.predecessor(self.case_root,**(kwargs|{key:'0'*64}))
        hr=self.work/'jupyterhub';f=hr/'hub-restore-save.intent';P.save(f,b'unexpected');
        with self.assertRaises(ValueError):P.predecessor(self.case_root,**kwargs)

    def test_corrupted_target_never_releases_restore_login(self):
        with self.assertRaises(T['TransportError']):self.cycle(corrupt_import=True)
        self.assertEqual(self.visits,['install','reboot']);self.assertFalse((self.case_root/'restore-result.json').exists())
        self.assertFalse((self.work/'jupyterhub'/'hub-restore-begin.intent').exists())

    def test_cold_refusals(self):
        obj={'name':'p0v3-'+'a'*24+'.ipynb','doc':{'nbformat':4,'cells':[{'id':'original-cell','cell_type':'code','execution_count':1,'source':P.cold['CODE'],'outputs':[{'output_type':'stream','name':'stdout','text':'55\n'}]}]}}
        self.disk.write_bytes(P.pack(obj));fs=Volumes(self.disk);obs={'name':obj['name'],'id':'original-cell','count':1};site={'siteId':uid(7),'policySha256':P.sha(PROFILE)}
        result=P.cold['observe'](fs,site,obs);self.assertEqual(result['users'],dict(zip(P.ROLES,[1,2,3])))
        for key,val in [((5,'.p0-hub-state'),b'running\n'),((4,'.p0-hub-state.pending'),b'starting\n'),((8,obj['name']),b'shared'),((2,'site-id'),uid(8).encode()),((6,'hub.sqlite-wal'),b'not clean')]:
            with patch.dict(fs.files,{key:val}), self.assertRaises(ValueError):P.cold['observe'](fs,site,obs)
        with closing(sqlite3.connect(':memory:')) as db:
            db.deserialize(fs.files[6,'hub.sqlite']);db.execute('UPDATE spawners SET server_id=1 WHERE user_id=2');db.commit()
            with self.assertRaises(ValueError):P.cold['db_users'](db.serialize())

    def test_wrong_case_and_profile(self):
        argv=self.argv.copy();argv[3]='0'*64
        with self.assertRaises(Exception):self.gate['appliance_browser_definition'](argv)
        self.case.binding['case']='wikijs--workflow--web--browser'
        with self.assertRaises(T['TransportError']):self.cycle()
        self.assertEqual(self.visits,[])
        for bad in (PROFILE.replace(b'HUB1',b'V4'),PROFILE+b'other-option=yes\n'):
            self.profile.write_bytes(bad)
            with self.assertRaises(T['TransportError']):T['policy'](self.profile,hub=True)
        with self.assertRaises(ValueError):W['unpack'](handoff('install'),'restore',P.sha(PROFILE))
        with self.assertRaises(ValueError):W['unpack'](handoff('reboot').replace(uid(2).encode(),uid(1).encode()),'reboot',P.sha(PROFILE))

if __name__=='__main__':unittest.main()

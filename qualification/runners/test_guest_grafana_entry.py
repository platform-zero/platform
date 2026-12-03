#!/usr/bin/python3
"""Assembled source control only. No network listeners, browser, actual site, consent or case receipt."""
from contextlib import contextmanager, redirect_stderr, nullcontext
import asyncio
from copy import deepcopy
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import AsyncMock
from unittest.mock import patch
from uuid import uuid4

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
sys.path.insert(0,str(ROOT/'image'))
transport=runpy.run_path(str(ROOT/'image/test-private-browser-transport.py'))
sys.path.pop(0)
sup=runpy.run_path(str(HERE/'guest_grafana_supervisor.py'))
sha=lambda b:hashlib.sha256(b).hexdigest()

def token():return secrets.token_hex(32)

def role_frame(d,phase,policy):
    first=phase=='install';cert='-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n';h=d['sample']
    fields=[d['site'],policy,*d['leaves'],*(a['subject'] for a in d['people']),str(h['at']),h['value'],h['scrape']]
    for a in d['people']:
        fields.extend([a['login'],str(a['id']),'1',sha(a['native'].encode())]);
        if first:fields.append(a['native'])
    frame='\n'.join(fields)+'\n'+cert*2+d['mailLeaf']+'\n'+cert
    if first:frame+=''.join(a[k]+'\n' for a in d['people'] for k in ('temporary','mail'))
    return frame.encode()

class Control(unittest.TestCase):
 def setUp(self):
    self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.work=Path(self.temp.name)
    self.pw=self.work/'playwright';self.pw.mkdir();(self.pw/'index.js').write_text('module.exports=require('+json.dumps(str(HERE/'test_guest_grafana_browser_io.cjs'))+');\n');self.io=self.work/'io.json';self.elf=Path('/usr/bin/true').resolve()
    notice=self.work/'notice';notice.write_text('Offline control only.\n');self.release=token();self.root=self.work/'grafana'
    retained=self.work/sup['POLICY_FILE']
    subprocess.run([sys.executable,'-IB',str(ROOT/'image/commission-policy.py'),'--owner-login','labowner',
                    '--owner-email','labowner@p0.invalid','--private-owner-mail','--grafana-roster','metricmaintainer','metricviewer',
                    '--planka-notice',str(notice),str(retained)],check=True)
    self.policy=sha(retained.read_bytes());self.pins=('-','-')
    self.args=types.SimpleNamespace(grafana=True,chromium_sha256=sha(self.elf.read_bytes()),grafana_image_sha256=self.release,
                                    grafana_policy_sha256=self.policy,playwright_module=self.pw,run=self.work)
    self.d={'site':str(uuid4()),'mailLeaf':token(),'leaves':[token() for _ in range(3)],'people':[], 'readOnly':False,
            'sample':{'at':1735732800,'value':'1735731900.123','scrape':'1735732795.023'}}
    for i,role in enumerate(('Editor','Viewer')):
        login=('metricmaintainer','metricviewer')[i];self.d['people'].append(dict(login=login,role=role,email=login+'@p0.home.arpa',subject=str(uuid4()),id=2+i,seed=base64.b32encode(secrets.token_bytes(20)).decode(),native=token(),mail=token(),temporary=token()))
    self.io.write_bytes(sup['raw'](self.d));self.io.chmod(0o600); self.clock=1700000001

 def run_entry(self,phase,d=None):
    d=d or self.d;entry=sup['main'];original=sup['module'];members={}
    # Only OS, certificate-tool, clock, mail-server and browser I/O are replaced.
    # Real filesystem custody, actor checks, worker exchange and both Node subprocesses run.
    def modules(name):
        obj=original(name);members[name]=obj
        if name=='guest_keycloak_browser.py':
            obj.bind_namespace=lambda:None;obj.empty_nss=lambda dbs:None;obj.issuer_discovery=lambda trust:None;obj.local_command=lambda *cmd:None
        if name=='guest_https_relay.py':
            obj.relay_trust=lambda identity,t,eps,auth:{k:(t/(k+'.pem'),None) for k in auth}
            # Retain driver launch, pipes, process status and EOF check. Preload only the fake OS/browser boundary.
            real=subprocess.Popen
            obj.driver.__wrapped__.__globals__['subprocess']=types.SimpleNamespace(Popen=lambda argv,**kw:real([argv[0],'--require',str(HERE/'test_guest_grafana_browser_io.cjs'),*argv[1:]],**kw),PIPE=subprocess.PIPE,DEVNULL=subprocess.DEVNULL)
        if name=='guest_owner_mail.py':
            @contextmanager
            def inbox(ca,pin,password,address):
                self.assertEqual(phase,'install');a=next(x for x in self.d['people'] if x['email']==address);self.assertEqual(password,a['mail'].encode());self.assertEqual(pin.decode(),self.d['mailLeaf']);yield a
            def deliver(a,seconds,parse):
                claims=dict(iss=obj.ISSUER,sub=a['subject'],typ='verify-email',eml=a['email']);payload=base64.urlsafe_b64encode(sup['raw'](claims)).rstrip(b'=').decode()
                return parse(('From: '+obj.SENDER+'\r\nTo: '+a['email']+'\r\n\r\n'+obj.ISSUER+'/login-actions/action-token?client_id=p0v3-edge&tab_id=t&key=x.'+payload+'.x\r\n').encode())
            obj._inbox=inbox;obj._await_link=deliver
        if name=='guest_grafana_host.py':
            def clock():self.clock+=30;return self.clock
            obj.exchange.__globals__['time']=types.SimpleNamespace(time=clock,sleep=lambda _:None)
        return obj
    cmd=transport['runner_command'](self.args,self.elf,'first-use' if phase=='install' else phase)+list(self.pins)
    self.assertEqual(cmd[:4],['/usr/bin/python3','-IB',str(HERE/'guest_grafana_supervisor.py'),phase]);self.assertEqual(cmd[5],self.policy)
    async def isolated():
        # Use the real fixed dispatch, opcode/length checks, stdio handoff and exit barrier.
        # No namespace or socket creation: virtio and unshare are external I/O boundaries.
        rx=asyncio.StreamReader();data=role_frame(d,phase,self.policy);op=b'E' if phase=='install' else b'U'
        rx.feed_data(transport['HEADER'].pack(op,0,len(data))+data)
        tx=types.SimpleNamespace(close=lambda:None,wait_closed=AsyncMock())
        async def launch(*argv,**kw):
            self.assertEqual(list(argv),['unshare','-U','--map-user=1000','--map-group=1000','setpriv','--no-new-privs','--',*cmd]);proc=types.SimpleNamespace(returncode=None)
            async def communicate(frame):
                with patch.dict(sup['worker'].__globals__,module=modules),patch.object(sys,'stdin',types.SimpleNamespace(buffer=io.BytesIO(frame))):
                    entry(argv[argv.index('--')+4:]);proc.returncode=0
            proc.communicate=communicate;return proc
        fn=transport['isolated'];subdir=Path(tempfile.mkdtemp(dir=self.work));stage='first-use' if phase=='install' else phase
        with patch.dict(fn.__globals__,namespace_setup=lambda *args:None,connect=AsyncMock(return_value=(rx,tx))),patch.object(asyncio,'start_server',AsyncMock(return_value=nullcontext())),patch.object(asyncio,'create_subprocess_exec',launch):
            await fn(subdir,'unused',self.elf,10,20,cmd,custody_root=self.work,phase=stage,policy_sha=self.policy,grafana=True)
    asyncio.run(isolated())
    self.pins=sup['checks'](self.root,phase,sha((self.work/'site-custody.json').read_bytes()))

 def install(self):
    self.run_entry('install');d=json.loads(self.io.read_bytes());self.assertEqual(d['creator'],'metricmaintainer');self.assertEqual(d['dashboard']['version'],1);d['readOnly']=True
    for a in d['people']:del a['temporary'],a['mail']
    self.io.write_bytes(sup['raw'](d));return self.io.read_bytes()

 def test_original_actors_record_source_and_independent_recovery(self):
    state=self.install();pins=self.pins
    for phase in ('reboot','restore'):
        if phase=='restore':self.io.unlink();self.io.write_bytes(state);self.io.chmod(0o600) # distinct external model copy, NOT a source lease proof
        self.run_entry(phase);self.assertEqual(self.io.read_bytes(),state);self.assertEqual(pins[0],self.pins[0]);self.assertNotEqual(pins[1],self.pins[1]);pins=self.pins
    with self.assertRaises(transport['TransportError']):self.run_entry('restore')

 def test_broken_create_ui_only_witnesses_read_of_api_seed(self):
    self.install()
    held=json.loads((self.root/'grafana-source.private').read_bytes())['oracle']
    self.assertEqual(held['dashboardOrigin'],'editor-api')
    self.assertTrue((self.root/'grafana-api-seed-dashboard.intent').is_file())
    host=sup['module']('guest_grafana_host.py')
    with self.assertRaises(ValueError):host.check_oracle(dict(held,dashboardOrigin='editor-ui'),held['binding'])

 def test_changed_projection_or_scrape_cannot_complete_reboot(self):
    self.install(); d=deepcopy(self.d);d['people'][1]['subject']=str(uuid4())
    with self.assertRaises(transport['TransportError']):self.run_entry('reboot',d)
    d=deepcopy(self.d);d['sample']['scrape']='1735732795.024'
    with self.assertRaises(transport['TransportError']):self.run_entry('reboot',d)
    self.assertFalse((self.root/'reboot.checked.json').exists())

 def test_changed_viewer_fails_in_driver(self):
    self.install();d=json.loads(self.io.read_bytes());d['people'][1]['role']='Admin';self.io.write_bytes(sup['raw'](d));original=self.io.read_bytes()
    with self.assertRaises(transport['TransportError']):self.run_entry('reboot')
    self.assertEqual(original,self.io.read_bytes());self.assertTrue((self.root/'grafana-reboot-host.intent').exists());self.assertFalse((self.root/'reboot.checked.json').exists())

 def test_no_live_admission(self):
    # Traverse the actual v2 selector, closure and adapter. Only no-effects mode.
    suite=HERE.parent;manifest=(suite/'cases/manifest.json').read_bytes();row=next(r for r in json.loads(manifest)['applianceCases'] if r.get('adapter')=='runners/guest_grafana_case.py')
    files=sorted({row['runner'],row['adapter'],*row['runnerFiles']});closure=sha(''.join(f'{f}\t{sha((suite/f).read_bytes())}\n' for f in files).encode())
    cmd=[sys.executable,'-IB',str(suite/row['runner']),'--check-appliance-browser','grafana--workflow--web--browser',sha(manifest),closure,str(self.work/'absent-image'),self.release,str(self.work/'unopened'),str(self.elf),self.args.chromium_sha256,str(self.pw),str(self.work/sup['POLICY_FILE']),'--no-effects']
    proc=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10);self.assertNotEqual(0,proc.returncode);self.assertIn(b'Grafana roster review image',proc.stderr);self.assertFalse((self.work/'unopened').exists())

if __name__=='__main__':unittest.main()

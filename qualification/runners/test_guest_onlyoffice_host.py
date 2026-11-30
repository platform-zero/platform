"""Host admission/record controls. No browser, enrolled user, socket, token or outcome packet.

Temporary original bytes below are codec/chain inputs, not site or appliance evidence.
The host cannot complete a journey on this source: assert its *actual* hold, not success.
"""
from pathlib import Path
from types import SimpleNamespace
import json
import runpy
import subprocess
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
W=SimpleNamespace(**runpy.run_path(str(HERE/'guest_onlyoffice_host.py')))
H=W.H

def number(i):return f'{i:064x}'
def uid(i):return f'00000000-0000-4000-8000-{i:012x}'

class Host(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)/'office'
        self.raw=b'P0-COMMISSION-OFFICE-V1\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\noffice=dedicated-document\nOffline exercising the decoder only\n'
        self.native={r:number(i+11) for i,r in enumerate(H.SEATS)}
        self.initial={r:{k:number(60+3*i+j) for j,k in enumerate(('temporary','mailPassword','replacement'))} for i,r in enumerate(H.SEATS)}
        actors={}
        for i,r in enumerate(H.SEATS):
            login='labowner' if i==0 else 'office'+r
            actors[r]={'login':login,'subject':uid(2+i),'email':login+('@p0.invalid' if i==0 else '@p0.home.arpa')}
        self.p={'site':uid(1),'actors':actors,'policySha256':H.digest(self.raw),'bundleSha256':number(6),
                'groups':{r:H.FILES.GROUPS[s] for r,s in H.SEATS.items()},'nativeCredentialSha256':{r:H.digest(v.encode()) for r,v in self.native.items()},
                'endpoints':{k:{'authority':a,'caSha256':number(20+i),'leafDerSha256':number(27+i)} for i,(k,a) in enumerate(
                    {**H.FILES.HOSTS,'office.p0.home.arpa':'office'}.items())},'mail':{'caSha256':number(40),'leafDerSha256':number(41)}}
        self.source=json.dumps({'binding':H.binding(self.p),'repo':uid(20),'fileUuid':uid(21),'sha256':number(22),
            'authorText':'Author review '+32*'a','editorText':'Editor review '+32*'b'},separators=(',',':')).encode()+b'\n'
        self.pin=H.oracle(self.source,self.p)

    def invoke(self,phase,**kw):
        # Deliberately unavailable external resources; native/Playwright/VM use is an error.
        return W.worker(phase=phase,p=self.p,roots={},records=self.root,module=None,browser=None,browser_pin=None,**kw)

    def test_install_stops_before_effects_and_mixed_policy_cannot_reach_hold(self):
        args=dict(native=self.native,initial=self.initial,policy_bytes=self.raw)
        with self.assertRaises(W.TransportHeld):self.invoke('install',**args)
        self.assertFalse(self.root.exists())
        foreign=self.raw+b'seafile-reader=filereader\n';self.p['policySha256']=H.digest(foreign)
        with self.assertRaisesRegex(ValueError,'custody refused'):self.invoke('install',**{**args,'policy_bytes':foreign})
        self.assertFalse(self.root.exists())

    def record_inputs(self):
        # Exercise the real private exclusive writers/verifiers, no mocked driver response.
        self.root.mkdir(mode=0o700); edits=self.root/'edits';edits.mkdir(mode=0o700)
        env={'PATH':'/usr/bin:/bin','LANG':'C'}
        js="const m=require('./guest_onlyoffice_contract.cjs');const j=m.journal(process.argv[1],'install',process.argv[2]);try{for(const a of m.actions)j.spend(a);j.complete();}finally{j.close();}"
        subprocess.run(['node','-e',js,str(edits),H.binding(self.p)],cwd=HERE,env=env,check=True)
        orig=self.root/'original.json';orig.write_bytes(self.source);orig.chmod(0o600)
        helper=H.IDENTITY.browser_helper();pins={}
        with H.IDENTITY.fixture(self.root) as fd:
            for phase in ('install','reboot'):
                # Only fixtures for pre-admission checks. No outer result/assertion created.
                who=number(80 if phase=='install' else 81)
                def save(k,v):return H.IDENTITY.save(helper,self.root,fd,k,v)
                start={'phase':phase,'projection':H.digest(H.FILES.raw(self.p)),'identity':who,'source':None if phase=='install' else self.pin}
                phase_anchor=save(phase+'.intent.json',W.start(phase,self.p,start['source'],pins.get('install'),None))
                anchor=save(phase+'.login.intent.json',start)
                for i,(role,action) in enumerate((H.FIRST if phase=='install' else ())+H.READ):
                    for grant in H.GRANTS:save(f'{phase}-{i}-{grant}.intent.json',{'anchor':anchor,'role':role,'action':action,'grant':grant})
                obj=H.check_records(self.root,fd,phase,self.p,self.source,self.pin,who)
                pins[phase]=save(phase+'.result.json',dict(obj,intent=phase_anchor))
        return pins

    def test_recovery_consumes_original_bytes_and_stops_without_writes(self):
        pins=self.record_inputs()
        def state():return {f.relative_to(self.root):H.digest(f.read_bytes()) for f in self.root.rglob('*') if f.is_file()}
        original=state()
        for phase in ('reboot','restore'):
            opts={'source_pin':self.pin,'install_result':pins['install'], 'reboot_result':pins['reboot'] if phase=='restore' else None}
            with self.assertRaises(W.TransportHeld):self.invoke(phase,**opts)
            self.assertEqual(state(),original)
            for changed in ({'source_pin':number(99)}, {'initial':self.initial},{'native':self.native},{'policy_bytes':self.raw}):
                with self.assertRaisesRegex(ValueError,'custody refused'):self.invoke(phase,**(opts|changed))
            self.assertEqual(state(),original)
        self.p['actors']['editor']['subject']=uid(98)
        with self.assertRaisesRegex(ValueError,'custody refused'):self.invoke('restore',source_pin=self.pin,install_result=pins['install'],reboot_result=pins['reboot'])
        self.assertEqual(state(),original)

    def test_original_record_replacement_even_with_same_role_is_not_admitted(self):
        pins=self.record_inputs()
        file=self.root/'edits/office-revoke-editor.intent'
        file.write_bytes((H.binding(self.p)+'\ngrant-editor\n').encode())
        with self.assertRaisesRegex(ValueError,'custody refused'):
            self.invoke('restore',source_pin=self.pin,install_result=pins['install'],reboot_result=pins['reboot'])
        self.assertFalse((self.root/'restore.intent.json').exists())

    def test_broker_rejects_foreign_phase_chain_before_any_password(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as ids:
            root=Path(d)
            class Pipe:
                def send(self,*args): raise AssertionError('grant before original identity chain')
            with H.IDENTITY.fixture(root) as fd,self.assertRaises(FileNotFoundError):
                H.exchange(Pipe(),p=self.p,native=self.native,phase='reboot',records=root,fd=fd,identity_dir=Path(ids),phase_pin=number(2),
                    source=self.source,source_pin=self.pin,install_pin=number(4),reboot_pin=None,policy_bytes=None,edit_dir=None)
            self.assertFalse(list(root.iterdir()))

if __name__=='__main__':unittest.main()

"""Offline only. Exercise proposed v2 selection and isolated worker; never launch a VM.

A source conflict precludes an INSTALL witness. Recovery controls start with an
explicitly synthetic prior worker fixture, not an install receipt for Case.
"""
import base64
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
KEY='firefly-iii--workflow--web--browser'
sha=lambda raw:hashlib.sha256(raw).hexdigest()
record=lambda obj:(json.dumps(obj,sort_keys=True,separators=(',',':'))+'\n').encode()
uuid=lambda n:'00000000-0000-4000-a000-'+str(n).zfill(12)

def load(path):return SimpleNamespace(**runpy.run_path(str(path)))

class Entry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(tmp.cleanup);cls.repo=Path(tmp.name)/'source'
        for name in ('image','qualification','compiler','src'):
            shutil.copytree(ROOT/name,cls.repo/name,ignore=shutil.ignore_patterns('__pycache__'))
        for p in sorted((ROOT/'qualification/coordination/browser-audit/proposals').glob('firefly-iii-*.patch')):
            subprocess.run(['git','apply','--check',p],cwd=cls.repo,check=True)
            subprocess.run(['git','apply',p],cwd=cls.repo,check=True)
        cls.runners=cls.repo/'qualification/runners';cls.suite=cls.runners.parent
        sys.path.insert(0,str(cls.repo/'image'))
        try:cls.tr=load(cls.repo/'image/test-private-browser-transport.py')
        finally:sys.path.pop(0)
        cls.ff=load(cls.runners/'guest_firefly_browser.py')

    def test_checked_host_entry_stops_on_specific_stock_route_without_reading_site_paths(self):
        host=load(self.suite/'scripts/qualified-runner.py');manifest=self.suite/'cases/manifest.json'
        row=next(r for r in json.loads(manifest.read_bytes())['cases'] if r['adapter']=='runners/firefly-iii-browser.py')
        files=sorted({row['runner'],row['adapter'],*row['runnerFiles']})
        pin=sha(''.join(f'{n}\t{sha((self.suite/n).read_bytes())}\n' for n in files).encode());args=['--check-appliance-browser',KEY,sha(manifest.read_bytes()),pin,*['/not-present']*7,'--no-effects']
        # Isolated Python dispatch as used by Kotlin. No caller secret or legal choice.
        proc=subprocess.run(['/usr/bin/python3','-IB',self.suite/row['runner'],*args],capture_output=True)
        self.assertEqual((proc.returncode,proc.stderr),(1,b'Qualified runner refused: ValueError\n'))
        with self.assertRaisesRegex(ValueError,'selected-r5-refuses'):host.appliance_browser(args)
        for n,h in load(self.runners/'appliance_keycloak_case.py').HOST_CODE.items():self.assertEqual(sha((self.repo/'image'/n).read_bytes()),h)

    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.work=Path(tmp.name);self.root=self.work/'firefly-iii'
        self.notice=self.work/'notice';self.notice.write_text('P0-COMMISSION-FINANCE-V1\nowner-login=labowner\nowner-email=labowner@p0.invalid\nqbittorrent=not-accepted\nowner-mail=private-delivery\nfinance-holder=financeholder\nfinance-outsider=financeoutsider\nSynthetic notice; not consent.\n');self.module=self.work/'module';self.module.mkdir()
        shutil.copyfile(self.runners/'test_firefly_offline_io.cjs',self.module/'index.js');self.elf=self.work/'not-chromium'
        self.args=SimpleNamespace(run=self.work,firefly=True,searxng=False,private_owner_mail=False,wikijs=False,account_ui_readback=False,chromium_sha256='a'*64,playwright_module=self.module,planka_notice=self.notice)

    def command(self,phase,pin=None):return self.tr.runner_command(self.args,self.elf,phase,finance_original=pin)

    def test_phase_entry_install_and_profile_refusals(self):
        cmd=self.command('first-use');self.assertEqual(Path(cmd[2]),self.runners/'guest_firefly_browser.py')
        with self.assertRaisesRegex(ValueError,'selected-r5-refuses'):
            self.ff.worker(cmd[3],Path(cmd[4]),cmd[5],Path(cmd[6]),Path(cmd[7]),cmd[8],cmd[9],b'')
        self.assertFalse(self.root.exists());self.assertFalse((self.work/'site-custody.json').exists())
        with self.assertRaises(Exception):self.command('restore')
        self.args.wikijs=True
        with self.assertRaises(Exception):self.command('first-use')

    def source(self):
        policy=self.tr.policy(self.notice,finance=True);self.assertEqual(policy,self.notice.read_bytes())
        logins=['labowner','financeholder','financeoutsider'];roles=('holder','outsider');realm=[];people={}
        for i,name in enumerate(logins,1):
            realm.append(dict(id=uuid(i),username=name,email=name+('@p0.home.arpa' if i>1 else '@p0.invalid'),emailVerified=False,
                              groups=['/finance-web'] if i>1 else ['/operators'],requiredActions=['UPDATE_PASSWORD','CONFIGURE_TOTP']))
            if i>1:people[roles[i-2]]=dict(subject=uuid(i),user=i,administration=i+5)
        ack=dict(financePeople=people,ownerSub=uuid(1),ownerId=1,ownerGroupId=1,ownerRole='owner',issuer='https://auth.p0.home.arpa/realms/p0v3',generation='q-000000000001')
        ca=b'-----BEGIN CERTIFICATE-----\ndGVzdA==\n-----END CERTIFICATE-----\n'
        frame=b'\n'.join([uuid(0).encode(),sha(policy).encode(),b'a'*64,b'b'*64,base64.b64encode(policy),record(realm).strip(),record(ack).strip(),ca+ca]);return frame,sha(policy)

    def prior(self,frame,policy):
        source,cas,ep,initial=self.ff.unpack(frame,'reboot',policy);bound=self.ff.projection(source);binding=bound['binding'];nonce='8'*24
        self.root.mkdir(mode=0o700);site=record(dict(bound,origins=ep,commissionedSource=sha(record(source))));self.ff.save(self.work/'site-custody.json',site)
        def put(n,x):self.ff.save(self.root/n,record(x))
        meta=dict(nonce=nonce,binding=binding);put('firefly-first-use.intent',meta);wallets={}
        for i,r in enumerate(self.ff.ROLES):
            a=source['ack']['financePeople'][r];wallets[r]=dict(a,id=[10,21][i]);
            for action in self.ff.ACTIONS|({'withdrawal'} if not i else set()):
                label=('Private wallet ' if i==0 else 'Separate wallet ')+nonce
                detail=None
                if action=='wallet': detail=dict(subject=a['subject'],administration=a['administration'],label=label,opening=['100.00','50.00'][i],currency='EUR',currencyId='1')
                if action=='withdrawal': detail=dict(wallet=wallets[r],source=label,merchant='Local grocer '+nonce,expense='Grocery expense '+nonce,currency='EUR',amount='12.34',date='2026-01-01T12:00')
                put(f'firefly-{r}-{action}.intent',dict(meta,role=r,action=action,detail=detail))
            self.ff.save(self.root/(r+'.totp'),bytes([65+i])*32);self.ff.save(self.root/(r+'.replacement'),bytes([97+i])*64)
        original=dict(meta,wallets=wallets,withdrawal=37);put('original.json',original);pin=sha(record(original))
        intent=dict(phase='install',site=sha(site),source=None);put('install.intent.json',intent)
        put('install.result.json',dict(phase='install',intent=sha(record(intent)),original=pin,binding=binding));return pin

    def test_recovery_worker_both_phases_with_original_pin_and_real_driver(self):
        frame,policy=self.source();pin=self.prior(frame,policy);before=self.ff.fingerprints(self.root)
        swapped=frame.replace(b'"user":3',b'"user":2');self.assertNotEqual(swapped,frame)
        with self.assertRaises(ValueError):self.ff.worker('reboot',self.root,policy,self.module,self.elf,'a'*64,pin,swapped)
        self.assertEqual(self.ff.fingerprints(self.root),before)
        load_real=runpy.run_path
        # Double only external OS namespace, browser admission, PKI/NSS, and
        # discovery I/O. Keep real JSON pipes, Node driver, projection, intents,
        # journal checks, session/OTP, HTML readback and negative predicates.
        def io(path,*args,**kw):
            d=load_real(path,*args,**kw)
            if Path(path).name=='guest_keycloak_browser.py':
                for k in ('bind_namespace','empty_nss','issuer_discovery','local_command'):d[k]=lambda *a:None
            if Path(path).name=='guest_https_relay.py':
                d['admit_browser']=lambda *a:None;d['relay_trust']=lambda *a:{'identity':(self.work/'synthetic-ca',None)}
            return d
        with patch.object(runpy,'run_path',side_effect=io):
            for phase in ['reboot','restore']:
                cmd=self.command(phase,pin)
                self.assertEqual(cmd[5],policy)
                with self.assertRaises(ValueError):self.ff.worker(cmd[3],self.root,policy,self.module,self.elf,cmd[8],'e'*64,frame)
                self.ff.worker(cmd[3],self.root,policy,self.module,self.elf,cmd[8],cmd[-1],frame)
                after=self.ff.fingerprints(self.root);self.assertEqual({k:after[k] for k in before},before)
                self.assertEqual(set(after)-set(before),{phase+'.intent.json',phase+'.result.json'});before=after
            with self.assertRaises(FileExistsError):self.ff.worker('restore',self.root,policy,self.module,self.elf,'a'*64,pin,frame)
        with self.assertRaises(ValueError):self.ff.unpack(frame+b'unexpected initial material','restore',policy)

if __name__=='__main__':unittest.main()

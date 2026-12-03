"""Run on committed source in the isolated source check. No VM, network or real identity."""
import base64
from contextlib import contextmanager, redirect_stdout, redirect_stderr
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
import unittest
from unittest.mock import patch

REPO=Path(__file__).resolve().parents[2]; RUN=REPO/'qualification/runners'
with patch.object(sys,'path',[str(REPO/'image'),*sys.path]):
    transport=SimpleNamespace(**runpy.run_path(str(REPO/'image/test-private-browser-transport.py')))
ns=runpy.run_path(str(RUN/'guest_alertmanager_host.py')); host=SimpleNamespace(**ns)
SUB=['10000000-0000-4000-8000-00000000000'+str(i) for i in range(4)]
CERT=b'-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n'
PW=Path(__file__).with_name('alertmanager_offline_chromium.cjs')
# External daemon calls only. Deterministic API ID, creation observed exactly once;
# the case key and row come FROM the native intent and issued ID, never from browser expectations.
SYNTHETIC='''set -euo pipefail
source "$1"; site=$2; shift 2
alerts_native_config() { :; }
alerts_native_add() { printf '%s\\n' "$1" >> "$site/attempts"; printf '10000000-0000-4000-8000-000000000003\\n'; }
alerts_native_get() { local k; read -r k < "$site/attempts"; printf '{"id":"%s","createdBy":"p0v3-qualification","comment":"Original private synthetic-only qualification %s","matchers":[{"name":"case","value":"%s","isRegex":false,"isEqual":true}],"startsAt":"2020-01-01T00:00:00Z","endsAt":"2099-01-01T00:00:00Z","status":{"state":"active"}}\\n' "$1" "$k" "$k"; }
alerts_native_original "$@"
'''
POLICY = (b'P0-COMMISSION-ALERTMANAGER1\nowner-login=labowner\nowner-email=labowner@p0.invalid\n'
          b'qbittorrent=not-accepted\nowner-mail=private-delivery\nalertmanager-excluded=alertsvisitor\n'
          b'No product notices selected.\n')

class Box:
    def __init__(self,a): self.a=a; self.ready=False
    def uid(self,cmd,*args):
        if cmd=='search': return 'OK',[b'1' if self.ready else b'']
        a=self.a; claim=base64.urlsafe_b64encode(json.dumps({'iss':'https://auth.p0.home.arpa/realms/p0v3','typ':'verify-email','eml':a['email'],'sub':a['subject']}).encode()).rstrip(b'=')
        msg=b'From: p0verify@p0.home.arpa\nTo: '+a['email'].encode()+b'\nContent-Type: text/plain\n\nhttps://auth.p0.home.arpa/realms/p0v3/login-actions/action-token?key=dummy.'+claim+b'.dummy\n'
        return ('OK',[b'1 (RFC822.SIZE %d)'%len(msg)]) if args[1]=='(RFC822.SIZE)' else ('OK',[(b'1',msg)])

class Host(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup); self.tmp=Path(self.tmp.name)
        self.root=self.tmp/'vm/alertmanager';self.root.parent.mkdir();self.site=self.tmp/'synthetic-site';self.site.mkdir(); self.notice=self.tmp/'notice';self.notice.write_bytes(POLICY);self.notice.chmod(0o600);self.pol=host.sha(transport.policy(self.notice,alerts=True))
        self.case=host.save(self.tmp/'case-intent.json',host.record({'case':host.KEY,'policySha256':self.pol,'mode':'scoped-appliance-browser','origin':'https://alerts.p0.home.arpa/'}))
    def producer(self,phase,ok=True,daemon=SYNTHETIC):
        r=subprocess.run(['bash','-c',daemon,'offline',RUN/'guest_alertmanager_native.sh',self.site,phase,self.case,SUB[0],self.pol,SUB[1],'d'*64],capture_output=True,timeout=10)
        self.assertEqual(r.returncode==0,ok);return r.stdout
    def frame(self,native,first):
        prefix=('\n'.join([SUB[0],self.pol,'b'*64,'c'*64,'d'*64])+'\n').encode(); people=('\n'.join(SUB[1:3])+'\n').encode()
        return prefix+native+people+CERT*2+((b'1'*64+b'\n'+b'2'*64+b'\n'+b'3'*64+b'\n'+b'4'*64+b'\n'+b'5'*64+b'\n'+CERT) if first else b'')
    @contextmanager
    def boundaries(self,world,override=None):
        identity=host.sibling('guest_keycloak_browser.py');relay=host.sibling('guest_https_relay.py');mail=host.sibling('guest_owner_mail.py')
        actors={r:{'subject':SUB[i+1],'login':u,'email':u+('@p0.invalid' if i==0 else '@p0.home.arpa')} for i,(r,u) in enumerate(zip(host.ROLES,host.PEOPLE))}
        @contextmanager
        def mailbox(ca,pin,password,address):
            a=next(a for a in actors.values() if address==a['login']+'@p0.home.arpa');box=Box(a); self.assertEqual(mail.uids(box),b'');box.ready=True; yield box
        mail._inbox=mailbox
        def userinfo(trust,url,bearer=None):
            self.assertEqual(url,identity.USERINFO)
            if bearer is None:return 401,b'{}'
            role,a=next((r,a) for r,a in actors.items() if bearer=='offline-userinfo-'+a['login'])
            flag=override[1] if override and role==override[0] else {'email_verified':True}
            return 200,host.record({'sub':a['subject'],'preferred_username':a['login'],'email':a['email'],**flag})
        identity.native_get=userinfo
        @contextmanager
        def transport(_effects,b,cas):
            self.assertEqual(b['actors'],actors); self.assertEqual(set(cas),{'identity','caddy'});yield identity,None,PW,Path('/not-an-executable'),relay
        original=host.sibling
        with patch.dict(os.environ,ALERTMANAGER_OFFLINE_WORLD=str(world)),patch.object(host.Effects,'transport',transport),patch.object(host.Effects,'otp',staticmethod(lambda seed:'123456')),patch.dict(host.host_phase.__globals__,sibling=lambda n:mail if n=='guest_owner_mail.py' else original(n)):
            yield
    def worker(self,p,data):
        pw=self.tmp/'node_modules/playwright';pw.mkdir(parents=True,exist_ok=True)
        command=transport.runner_command(SimpleNamespace(alertmanager=True,alerts_policy_sha256=self.pol,chromium_sha256='b'*64,playwright_module=pw,
            account_ui_readback=False,searxng=False,wikijs=False,run=self.root.parent,planka_notice=self.notice,accept_disposable_qbt_notice=False),
            Path('/not-an-executable'),{'install':'first-use','reboot':'reboot','restore':'restore'}[p])
        self.invoke(command,p,data)
    def invoke(self,command,p,data):
        self.assertEqual(command[:3],['/usr/bin/python3','-IB',str(RUN/'guest_alertmanager_host.py')]); self.assertEqual(command[3:6],[p,str(self.root),self.pol])
        with patch.object(sys,'stdin',SimpleNamespace(buffer=io.BytesIO(data))):host.main(command[3:])
    def test_real_host_driver_and_native_producer_all_three_boots(self):
        disk=self.site;native=self.producer('first-use');self.producer('first-use',False)
        world=self.tmp/'offline-dom';world.write_bytes(host.record({'row':json.loads(base64.b64decode(native.splitlines()[3])), 'subjects':dict(zip(host.PEOPLE,SUB[1:3]))}))
        with self.boundaries(world):
            for i,p in enumerate(host.PHASES):
                if p=='restore':
                    self.site=self.tmp/'offline-independent-copy';shutil.copytree(disk,self.site)
                if i:self.assertEqual(self.producer(p),native)
                self.worker(p,self.frame(native,not i));pin=host.checks(self.root,p,host.sha(host.private(self.root.parent/'site-custody.json')))
                if i:self.assertEqual(original,pin)
                else:original=pin
                self.assertEqual(len((self.site/'attempts').read_bytes().splitlines()),1)
            with self.assertRaises(FileExistsError):self.worker('restore',self.frame(native,False))
    def refused_verification(self,role,flag):
        native=self.producer('first-use');world=self.tmp/'world'
        world.write_bytes(host.record({'row':json.loads(base64.b64decode(native.splitlines()[3])), 'subjects':dict(zip(host.PEOPLE,SUB[1:3]))}))
        with self.boundaries(world,(role,flag)),self.assertRaisesRegex(ValueError,'Alertmanager host contract refused'):
            self.worker('install',self.frame(native,True))
        self.assertTrue((self.root/(role+'.redeem.intent')).exists())
        self.assertFalse((self.root/(role+'.identity')).exists());self.assertFalse((self.root/'install.result.json').exists())

    def test_operator_false(self): self.refused_verification('operator',{'email_verified':False})
    def test_operator_missing(self): self.refused_verification('operator',{})
    def test_excluded_false(self): self.refused_verification('excluded',{'email_verified':False})
    def test_excluded_missing(self): self.refused_verification('excluded',{})

    def test_signed_in_but_wrong_excluded_membership_fails_without_reseeding(self):
        native=self.producer('first-use');world=self.tmp/'world';state={'row':json.loads(base64.b64decode(native.splitlines()[3])), 'subjects':dict(zip(host.PEOPLE,SUB[1:3]))}
        world.write_bytes(host.record(state))
        with self.boundaries(world):
            self.worker('install',self.frame(native,True));world.write_bytes(host.record(dict(state,excludedGranted=True)))
            with self.assertRaises(RuntimeError):self.worker('reboot',self.frame(self.producer('reboot'),False))
            self.assertFalse((self.root/'reboot.result.json').exists());self.assertTrue((self.root/'reboot-excluded-original-otp.intent').exists())
            self.assertEqual(len((self.site/'attempts').read_bytes().splitlines()),1)

    def test_alertmanager_never_derives_a_legal_decision_from_free_text_or_consent(self):
        for bad in (POLICY.replace(b'not-accepted',b'accept-notice'), b'No product notices selected.\n',
                    POLICY.replace(b'alertsvisitor',b'outsider'), POLICY+b'qbittorrent=accept-notice\n'):
            self.notice.write_bytes(bad)
            with self.assertRaises(transport.TransportError): transport.policy(self.notice,alerts=True)
        self.notice.write_bytes(POLICY)
        for switch in ('consent','owner_mail','wiki','ntfy','seafile','forgejo'):
            with self.assertRaises(transport.TransportError): transport.policy(self.notice,alerts=True,**{switch:True})
        self.assertEqual(transport.policy(self.notice,alerts=True),self.notice.read_bytes())

    def test_v2_checked_entry_and_notice_free_launch_preallocation(self):
        # The image/package/capacity are external admissions; no QEMU executable or image is opened.
        # Use an ephemeral non-/tmp directory for this one test of the actual path rules.
        runner=runpy.run_path(str(REPO/'qualification/scripts/qualified-runner.py'))
        manifest=(REPO/'qualification/cases/manifest.json').read_bytes(); row=next(r for r in json.loads(manifest)['cases'] if r['serviceId']=='alertmanager' and r['surface']=='WEB')
        files=sorted({row['runner'],row['adapter'],*row['runnerFiles']}); self.assertIn('runners/guest_alertmanager_native.sh',files)
        closure=host.sha(''.join(f'{n}\t{host.sha((REPO/"qualification"/n).read_bytes())}\n' for n in files).encode())
        real=runpy.run_path
        reached=[]
        class Preallocation(Exception): pass
        def with_external_doubles(path,*a,**k):
            mod=real(path,*a,**k)
            if Path(path).name=='appliance_keycloak_case.py':
                mod['execute'].__globals__.update(playwright_tree=lambda module:mod['PW_TREE'],
                                                  ALERTMANAGER_IMAGE=host.sha(b'offline image'))
            if Path(path).name=='test-private-browser-transport.py':
                def inspect(argv,stage,*,capture):
                    self.assertEqual(argv[:5],['qemu-img','info','-f','qcow2','--output=json']);return b'{"format-specific":{"data":{}}}'
                def media_policy(image,scratch):
                    self.assertEqual(image.read_bytes(), b'offline image'); return host.sha(b'owner-email\nowner-login\n')
                def no_disk(*args,**kw):
                    reached.append('new blank site requested'); raise Preallocation
                mod['scoped_alertmanager_site_policy']=media_policy
                mod['launch'].__globals__.update(quiet=inspect,new_site=no_disk)
            return mod
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as short:
            p=Path(short);elf=p/'elf';elf.write_bytes(b'\x7fELFoffline');elf.chmod(0o700);module=p/'pw';module.mkdir();image=p/'image';image.write_bytes(b'offline image');image.chmod(0o400);target=p/'c'
            argv=['--check-appliance-browser',host.KEY,host.sha(manifest),closure,str(image),host.sha(image.read_bytes()),str(target),str(elf),host.sha(elf.read_bytes()),str(module),str(self.notice),'--no-effects']
            with patch.object(runpy,'run_path',with_external_doubles),patch.object(shutil,'disk_usage',return_value=SimpleNamespace(free=0)) as capacity,redirect_stdout(io.StringIO()) as out:
                runner['appliance_browser'](argv)
                capacity.assert_not_called()
                self.assertIn('no site or VM',out.getvalue());self.assertFalse(target.exists())
                live=['--execute-appliance-browser',*argv[1:-1],'--use-original-alertmanager1-policy']
                with redirect_stderr(io.StringIO()) as reason, self.assertRaises(ValueError): runner['appliance_browser'](live)
                self.assertIn('cold recovery capacity', reason.getvalue()); capacity.assert_called_once_with(target.parent)
                self.assertFalse(target.exists()); capacity.return_value=SimpleNamespace(free=2**40)
                with self.assertRaisesRegex(ValueError,'missing disposable policy choice'):
                    runner['appliance_browser']([*live[:-1],'--accept-disposable-qbt-notice'])
                self.assertFalse(target.exists())
                self.notice.write_bytes(POLICY.replace(b'not-accepted',b'accept-notice'))
                with self.assertRaisesRegex(RuntimeError,'original notice-free ALERTMANAGER1 policy required'): runner['appliance_browser'](live)
                self.assertFalse(target.exists()); self.notice.write_bytes(POLICY)
                image.chmod(0o600); image.write_bytes(b'foreign image'); image.chmod(0o400)
                foreign=list(argv); foreign[5]=host.sha(b'foreign image')
                with self.assertRaises(ValueError): runner['appliance_browser'](foreign)
                self.assertFalse(target.exists())
                image.chmod(0o600);image.write_bytes(b'offline image');image.chmod(0o400)
                store=p/'keys';store.mkdir(mode=0o700)
                with patch.dict(os.environ,P0_SITE_RECOVERY_STORE=str(store)),self.assertRaises(Preallocation):
                    runner['appliance_browser'](live)
                self.assertEqual(reached,['new blank site requested'])
                self.assertEqual(json.loads((target/'case-intent.json').read_bytes())['policySha256'], host.sha(POLICY))
                self.assertFalse((target/'vm/site.raw').exists()); self.assertEqual(list(store.iterdir()),[])

    def cycle_below_hold(self, change_after=None):
        # Exercise Case/cycle with test-owned storage, simulated boots and doubled worker I/O.
        # A modeled phase result cannot authorize execution of the production CLI.
        runner=runpy.run_path(str(REPO/'qualification/scripts/qualified-runner.py'))
        Case=runpy.run_path(str(RUN/'appliance_keycloak_case.py'))['Case']
        image=self.tmp/'release'; image.write_bytes(b'public model, not an image'); image.chmod(0o400)
        root=self.tmp/'scoped'; work=root/'vm'; disk=work/'site.raw'; self.root=work/'alertmanager'
        policy=transport.policy(self.notice,alerts=True); self.assertIn(b'qbittorrent=not-accepted\n',policy)
        row,=(r for r in json.loads((REPO/'qualification/cases/manifest.json').read_bytes())['cases']
              if r['serviceId']=='alertmanager' and r['variant']=='BROWSER')
        def save(path,payload):
            pin=runner['save'](path,payload)
            if path.name==change_after:
                # Mutate only the test's disposable host custody between phases.
                # A post-boot rejection is too late: no new login may happen.
                (self.root/'operator.replacement').write_bytes(b'changed original')
            return pin
        cold=runpy.run_path(str(REPO/'image/cold-site.py'))
        cold['check_site']=lambda fd:self.assertEqual(os.pread(fd,32,0),b'synthetic P0SITE')
        case=Case(root,dict(case=host.KEY,imageSha256=transport.digest(image),policySha256=self.pol),row,
                  lambda:self.assertEqual(transport.digest(image),case.image_sha),save,cold)
        case.claim(); self.case=case.records['case-intent.json']; work.mkdir(); disk.write_bytes(b'synthetic P0SITE')
        module=self.tmp/'module'; module.mkdir(); browser=Path('/not-an-executable'); world=self.tmp/'page-model'
        args=SimpleNamespace(alertmanager=True,alerts_policy_sha256=self.pol,run=work,playwright_module=module,
            chromium_sha256='b'*64,account_ui_readback=False,wikijs=False,searxng=False,cold_seconds=1)
        boots=[]; copies=[]; original_site=self.site
        def cold_copy(w,source,seconds):
            self.assertEqual(source,disk); target=w/'restored.raw'; shutil.copyfile(source,target)
            self.site=self.tmp/'copy'; shutil.copytree(original_site,self.site); copies.append(target)
            if change_after=='cold-copy': (self.root/'operator.replacement').write_bytes(b'changed during copy')
            cut=transport.file_identity(source)
            if change_after=='stale-cut': cut=(*cut[:-1],cut[-1]-1)
            return target,cut,transport.digest(source)
        def boot(opts,release,elf,phase_dir,selected_disk,sid,injected,command,*,phase,custody_root,policy_sha):
            boots.append(phase); first=phase=='first-use'; self.assertEqual(opts.alerts_casepin,self.case)
            self.assertEqual((sid,policy_sha,injected),(SUB[0],self.pol,policy if first else None))
            self.assertEqual(selected_disk,copies[0] if phase=='restore' else disk)
            native=self.producer(phase)
            if first:
                world.write_bytes(host.record({'row':json.loads(base64.b64decode(native.splitlines()[3])),
                                    'subjects':dict(zip(host.PEOPLE,SUB[1:3]))}))
            self.invoke(command,'install' if first else phase,self.frame(native,first))
        with self.boundaries(world),patch.dict(transport.cycle.__globals__,cold_copy=cold_copy,run_phase=boot):
            if change_after:
                reason='stopped source changed before restore boot' if change_after=='stale-cut' else 'original service custody changed before recovery'
                with self.assertRaisesRegex(transport.TransportError,reason):
                    transport.cycle(args,image,browser,work,disk,SUB[0],policy,case=case)
            else:
                transport.cycle(args,image,browser,work,disk,SUB[0],policy,case=case)
        self.assertEqual(len((original_site/'attempts').read_bytes().splitlines()),1)
        if change_after:
            expected=['first-use'] if change_after=='install-result.json' else ['first-use','reboot']
            self.assertEqual(boots,expected); self.assertFalse((root/'restore-result.json').exists())
            self.assertEqual(bool(copies),change_after in ('cold-copy','stale-cut'))
            self.assertEqual((root/(transport.PHASES[len(boots)]+'-intent.json')).exists(),bool(copies))
        else:
            self.assertEqual(boots,list(transport.PHASES)); self.assertTrue(case.fenced)
            i,reboot,r=[runner['load'](root/n) for n in ('install-result.json','reboot-check.json','restore-result.json')]
            self.assertEqual([i['originalSilenceOracleSha256']]*2,[p['originalSilenceOracleSha256'] for p in (reboot,r)])
            self.assertEqual(r['sourceInstallSha256'],case.records['install-result.json'])
            self.assertEqual(len((self.site/'attempts').read_bytes().splitlines()),1)

    def test_cycle_binds_real_service_results_to_install_and_stopped_source(self):
        self.cycle_below_hold()

    def test_changed_install_custody_stops_before_reboot(self):
        self.cycle_below_hold('install-result.json')

    def test_changed_reboot_custody_stops_before_copy(self):
        self.cycle_below_hold('reboot-check.json')

    def test_custody_changed_during_copy_stops_before_restore_boot(self):
        self.cycle_below_hold('cold-copy')

    def test_stale_source_cut_stops_before_restore_boot(self):
        self.cycle_below_hold('stale-cut')

    def test_lost_native_ack_is_never_reissued(self):
        lost=SYNTHETIC.replace('>> "$site/attempts";', '>> "$site/attempts"; return 1;')
        self.assertNotEqual(lost,SYNTHETIC);self.producer('first-use',False,lost)
        self.assertTrue((self.site/'alertmanager-qualification/create.intent').is_file())
        self.producer('first-use',False);self.producer('reboot',False);self.producer('restore',False)
        self.assertEqual(len((self.site/'attempts').read_bytes().splitlines()),1)

    def test_missing_or_foreign_native_never_spends_first_use(self):
        native=self.producer('first-use');first=self.frame(native,True);faults=[first.replace(native,b''),first.replace(native.splitlines()[1],b'0'*64),
            first.replace(SUB[1].encode(),SUB[2].encode()),first.replace(native.splitlines()[0],b'0'*64),first.replace(b'd'*64,b'e'*64)]
        with patch.object(host.Effects,'transport',side_effect=AssertionError('spent first use')):
            for wrong in faults:
                with self.subTest(),self.assertRaises((ValueError,IndexError,TypeError)):self.worker('install',wrong)
                self.assertFalse(self.root.exists())
        # Never reseed even with an admitted phase name and missing original custody.
        (self.site/'alertmanager-qualification/id').unlink();self.producer('restore',False)
        self.assertEqual(len((self.site/'attempts').read_bytes().splitlines()),1)

if __name__=='__main__':unittest.main()

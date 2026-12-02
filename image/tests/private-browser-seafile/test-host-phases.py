"""Source-only caller -> worker -> custody brokers -> JS service driver, all phases.
Native observations are synthetic, not accepted records. No service, socket, site,
namespace, image, Chromium, real mail, policy enrollment or result publication.
"""
from contextlib import contextmanager, ExitStack, nullcontext, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE=Path(__file__).resolve().parent
RUNNERS=HERE.parents[2]/'qualification/runners'
sys.path[:0]=[str(HERE),str(RUNNERS)]
import component as host
import guest_keycloak_browser as kc
import guest_https_relay as tls
import guest_owner_mail as mail
import guest_seafile_identity as sf
import test_guest_seafile_identity as fixture

REAL_BROWSER=host.browser
import stopped_tree as st
import worker


class Host(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.records,self.files,self.target=[self.root/n for n in ('sf-records','sf-files','native-io')]
        for d in (self.records,self.files,self.target):d.mkdir(mode=0o700)
        self.p=fixture.inputs();self.c=fixture.grants();self.native={r:fixture.hexval(41+i) for i,r in enumerate(sf.ROLES)}
        self.rows=[];self.pins={};self.cpin=None;self.actions=[];self.grants=[]
        for r,login in zip(sf.ROLES,host.LOGINS):
            a=self.p['actors'][r];a.update(login=login,email=login+('@p0.invalid' if r=='owner' else '@p0.home.arpa'))
            self.rows.append([a['subject'],login,a['email'],True,True,0,[['otp','1'*64],['password','2'*64]]])
        raw=b'\n'.join(sf.raw(row) for row in self.rows);self.engine=Mock();self.engine.pod.return_value=raw
        self.issuer=host.keycloak_witness(self.engine,self.p)
        ca=b'-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n';self.roots=dict.fromkeys([*sf.HOSTS.values(),'mail'],ca.decode())
        self.p['mail']={'leafDerSha256':sf.sha(b'leaf'),'caSha256':sf.sha(ca)}
        for v in self.p['endpoints'].values():v['caSha256']=sf.sha(ca)

    def drive(self,phase,call=None,*,settled_exists=b'1',settled_uidnext=b'2'):
        first=phase=='install';stack=ExitStack()
        def patched(obj,name,**kw):return stack.enter_context(patch.object(obj,name,**kw))
        def readback(_,url,bearer=None):
            self.assertEqual(url,kc.USERINFO)
            if bearer is None:return 401,b''
            a=self.p['actors'][self.last];self.assertTrue(bearer=='synthetic-bearer-'+self.last)
            return 200,sf.raw({'sub':a['subject'],'preferred_username':a['login'],'email':a['email'],'email_verified':True})
        @contextmanager
        def driver(_kc,script,module,browser,mode):
            self.assertEqual(script,RUNNERS/'guest_seafile_driver.cjs')
            if mode=='untrusted':yield fixture.Pipe([{'untrusted':'three-private-origins'}]);return
            if mode=='journey':
                # Only the UI boundary is substituted; JS journal, actor gates,
                # custody protocol, runSeafile, hashes and final comparisons run.
                with subprocess.Popen(['/usr/bin/node',HERE/'test-native-io.cjs'],cwd=self.target,stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as child:
                    try:
                        yield kc.BrowserPipe(child);child.stdin.close();self.assertEqual(child.wait(5),0);self.assertFalse(child.stdout.read(1))
                    finally:
                        if child.poll() is None:child.kill()
                return
            self.assertEqual(mode,'identity');owner=self
            class NativeForms:
                def send(self,msg):
                    if 'role' in msg:
                        self.role=msg['role'];owner.last=self.role
                        owner.assertEqual(msg,{'phase':phase,'role':self.role,'site':owner.p['site'],'actors':owner.p['actors']})
                        self.steps=iter(sf.ACTIONS if first else ('enrolled-password','original-otp'))
                    else:
                        value=msg['value'];g=self.grant;r=self.role;seed='ABC'[sf.ROLES.index(r)]*32
                        expected={'temporary-password':owner.c[r]['temporary'],'change-password':owner.c[r]['replacement'],
                            'redeem-mail':'synthetic-verification','enrolled-password':owner.c[r]['replacement']}.get(g)
                        if expected is not None:owner.assertTrue(value==expected)
                        else:owner.assertTrue(value==kc.browser_helper().totp(seed,'sha256'))
                        owner.grants.append((phase,r,g))
                def receive(self,timeout):
                    self.grant=next(self.steps,None)
                    if self.grant:return {'role':self.role,'grant':self.grant,**({'seed':'ABC'[sf.ROLES.index(self.role)]*32} if self.grant=='enroll-totp' else {})}
                    return {'role':self.role,'binding':sf.projection(owner.p),'bearer':'synthetic-bearer-'+self.role}
            yield NativeForms()
        def worker_transport(*argv,input,**_):
            self.assertTrue(str(argv[-1]).endswith('worker.py'));packet=kc.read_json(input);self.actions.append(packet['phase'])
            self.assertEqual('credentials' in packet,first);self.assertEqual('mail' in packet['roots'],first)
            return sf.raw(worker.phase_worker(input,RUNNERS,self.records,self.files))
        with stack:
            patched(host,'listeners',side_effect=lambda e,allow:nullcontext() if e is self.engine and allow==first else self.fail('relay phase'))
            patched(host,'run',side_effect=worker_transport)
            for name in ('bind_namespace','issuer_discovery','empty_nss','local_command'):patched(kc,name)
            patched(tls,'admit_browser');patched(tls,'relay_trust',return_value={v:(Path(v),None) for v in sf.HOSTS.values()})
            patched(kc,'native_get',side_effect=readback);patched(tls,'driver',side_effect=driver)
            patched(sf.time,'sleep');patched(sf.time,'time',return_value=1800000000)
            if first:
                patched(mail,'_inbox',side_effect=lambda *args:nullcontext(object()))
                patched(mail,'_await_link',return_value='synthetic-verification')
                # Only IMAPS/TLS are doubled for the settled EXAMINE checkpoint.
                conn=patched(worker.imaplib,'IMAP4_SSL').return_value.__enter__.return_value
                conn.sock.getpeercert.side_effect=lambda binary=False:b'leaf' if binary else {'subjectAltName':[('DNS','mail')]}
                conn.login.return_value=('OK',[])
                def examine(mailbox,readonly=False):
                    self.assertEqual((mailbox,readonly),('INBOX',True));return 'OK',[settled_exists]
                conn.select.side_effect=examine
                conn.response.side_effect=lambda key:(key,[{'UIDNEXT':settled_uidnext,'UIDVALIDITY':b'1'}[key]])
                conn.status.side_effect=AssertionError('ungranted STATUS')
                conn.fetch.side_effect=conn.uid.side_effect=AssertionError('unexpected mail retrieval')
                patched(worker.ssl,'SSLContext')
            else:
                for name in ('_inbox','_await_link'):patched(mail,name,side_effect=AssertionError('recovery-mail'))
                patched(worker.imaplib,'IMAP4_SSL',side_effect=AssertionError('recovery-mail'))
            if call:
                args,kw=call;return REAL_BROWSER(*args,**kw)
            w=REAL_BROWSER(self.engine,phase,self.p,self.c if first else None,self.native,self.roots,self.pins,
                original_issuer=None if first else self.issuer,work=self.root,custody_pin=self.cpin,approved=self.p['policySha256'])
        if first:self.pins.update(file=w['file'],install=w['identity'])
        else:self.assertEqual(self.pins['file'],w['file'])
        if phase=='reboot':self.pins['reboot']=w['identity']
        self.cpin=host.browser_custody(self.root)

    def lifecycle(self,*,change_source=False):
        # Start at the production post-render host entry. No commissioning,
        # fabricated site deployment or install result passed to a real runner.
        source=self.root/'original';self.target.rename(source);self.target=source
        pin=sf.sha(b'sealed control bytes');self.p['policySha256']=pin
        (source/'volumes/mail-store').mkdir(parents=True);(source/'inputs').mkdir()
        (source/'site-id').write_text(self.p['site']+'\n')
        for name in ('commission.policy','inputs/fixture-terms.md'):
            f=source/name;f.write_bytes(b'sealed control bytes');f.chmod(0o400)
        site_pki=(self.p.pop('endpoints'),self.p.pop('mail'),self.roots)
        def mounted(work):
            if change_source:(source/'note').write_bytes(b'changed source')
            self.target=work/'copy';return self.target # mount namespace boundary only
        def command(*args,**kw):
            if args[:2]==('sync','-f'):return
            self.assertEqual(args[:3],('rsync','-aHAX','--numeric-ids'))
            subprocess.run(args,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
        with ExitStack() as stack, redirect_stdout(io.StringIO()):
            for name,value in [('SITE',source),('run',command),('pki',lambda:site_pki),('mount_copy',mounted),
                ('browser',lambda *args,**kw:self.drive(args[1],(args,kw)))]:stack.enter_context(patch.object(host,name,value))
            host.run_phases(self.root,'a'*40,stack,self.engine,pin,self.p,self.c,self.native)
        witnesses=[json.loads((self.root/(s+'.component-witness')).read_bytes()) for s in ('install','restart','stopped-copy')]
        self.assertEqual([w['browser']['file'] for w in witnesses],[witnesses[0]['browser']['file']]*3)
        self.assertTrue(all(w['componentOnly'] for w in witnesses));st.verify_copy(source,self.target,
            witnesses[1]['frozenRestartSource'],witnesses[0]['stoppedInstall']) # fixture recovery made zero application changes

    def test_mail_settlement_stops_after_original_file_oracle_without_publishing(self):
        with self.assertRaisesRegex(sf.WitnessStopped,'^seafile-mail-settlement-count$'):
            self.drive('install',settled_exists=b'2')
        self.assertTrue((self.files/'seafile-source.json').is_file())
        self.assertEqual(self.actions,['install']);self.assertFalse(self.pins)
        self.assertFalse((self.root/'install.component-witness').exists())

    def test_single_message_with_missing_uidnext_is_not_a_settled_witness(self):
        with self.assertRaisesRegex(sf.WitnessStopped,'^seafile-mail-settlement-uids$'):
            self.drive('install',settled_uidnext=None)
        self.assertFalse(self.pins)

    def test_independent_stopped_copy_and_all_three_host_phases(self):
        self.lifecycle()
        self.assertEqual(self.actions,['install','reboot','restore']);self.assertEqual(len(self.grants),24)
        self.assertEqual({g for p,r,g in self.grants if p!='install'},{'enrolled-password','original-otp'})
        self.assertEqual({p.name for p in self.files.iterdir()},{'seafile-source.json',*('seafile-'+a+'.intent' for a in ('create','upload','share'))})

    def test_wrong_actor_or_substituted_file_before_any_recovery_grant(self):
        self.drive('install');good=self.p['actors']['reader']['login'];self.p['actors']['reader']['login']='another'
        with self.assertRaisesRegex(host.Refusal,'original-handoff'):self.drive('reboot')
        self.p['actors']['reader']['login']=good;self.pins['file']='e'*64
        with self.assertRaisesRegex(ValueError,'seafile-identity-refused'):self.drive('reboot')
        self.assertTrue(all(p=='install' for p,_,_ in self.grants));self.assertFalse((self.records/'reboot.intent.json').exists())

    def test_changed_frozen_source_refused_before_restore_driver(self):
        with self.assertRaisesRegex(host.Refusal,'^stopped-source-changed$'):self.lifecycle(change_source=True)
        self.assertEqual(self.actions,['install','reboot']);self.assertFalse((self.root/'stopped-copy.component-witness').exists())

    def test_changed_bytes_not_accepted_or_repaired_on_restore(self):
        self.drive('install');self.drive('reboot');(self.target/'note').write_bytes(b'changed synthetic content');before=st.tree(self.target)
        with self.assertRaises(ValueError):self.drive('restore')
        st.verify_unchanged(self.target,before);self.assertTrue((self.records/'restore.file-login.intent.json').is_file())

if __name__=='__main__':unittest.main()

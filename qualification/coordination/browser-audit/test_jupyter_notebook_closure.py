#!/usr/bin/env python3
"""Compose public Hub and Notebook patches in disposable source. No product/VM/browser."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
HUB_REV = '9d9c9b990d2f690eec2cad74b57c82e48149f752'
HUB = 'jupyterhub--workflow--web--browser'
AUDIT = Path('qualification/coordination/browser-audit')
RUN = Path('qualification/runners')
sha = lambda data: hashlib.sha256(data).hexdigest()


class Closure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(); cls.addClassCleanup(tmp.cleanup)
        cls.src = Path(tmp.name)/'source'; cls.src.mkdir()
        # Only committed source files, never private state or another worktree.
        data = subprocess.check_output(['git','archive','HEAD'],cwd=ROOT)
        subprocess.run(['tar','-x','-C',cls.src],input=data,check=True)
        for f in ['guest_jupyterhub_phase.cjs','guest_jupyterhub_record.cjs','guest_jupyterhub_login.cjs','guest_jupyterhub_mail.py']:
            p = RUN/f; (cls.src/p).write_bytes(subprocess.check_output(['git','show',f'{HUB_REV}:{p}'],cwd=ROOT))
        roster = subprocess.check_output(['git','show',f'{HUB_REV}:{AUDIT}/proposals/jupyterhub-roster.patch'],cwd=ROOT)
        subprocess.run(['git','apply','-'],cwd=cls.src,input=roster,check=True)
        subprocess.run(['git','apply',cls.src/AUDIT/'proposals/jupyter-notebook-v2.patch'],cwd=cls.src,check=True)
        cls.runner=runpy.run_path(str(cls.src/'qualification/scripts/qualified-runner.py'))
        # Use the real patched encoder, never an --accept flag. No site is provisioned.
        notice=Path(tmp.name)/'notice'; notice.write_text('Inert parser input, not consent.\n')
        policy=Path(tmp.name)/'policy'
        subprocess.run([sys.executable,'-IB',cls.src/'image/commission-policy.py','--owner-login','labowner',
                        '--owner-email','labowner@p0.invalid','--planka-notice',notice,'--private-owner-mail',
                        '--hub-roster',policy],check=True)
        cls.policy=policy.read_bytes()
        cls.gate=runpy.run_path(str(cls.src/RUN/'appliance_keycloak_case.py'))
        cls.identity=SimpleNamespace(**runpy.run_path(str(cls.src/RUN/'guest_keycloak_browser.py')))
        cls.relay=runpy.run_path(str(cls.src/RUN/'guest_https_relay.py'))
        manifest=(cls.src/'qualification/cases/manifest.json').read_bytes()
        cls.row,=[r for r in json.loads(manifest)['cases'] if (r['serviceId'],r['variant'])==('jupyterhub','BROWSER')]
        files=sorted({cls.row['runner'],cls.row['adapter'],*cls.row['runnerFiles']})
        cls.binding=dict(case=HUB,policySha256=sha(cls.policy),manifestSha256=sha(manifest),sourceClosureSha256=sha(''.join(
            f'{f}\t{sha((cls.src/"qualification"/f).read_bytes())}\n' for f in files).encode()),imageSha256=sha(b'no image'))

    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'case'
        # Test only the external block-device boundary with a regular synthetic file.
        @contextlib.contextmanager
        def lease(fd):
            fcntl.fcntl(fd,fcntl.F_SETLEASE,fcntl.F_WRLCK)
            try: yield
            finally: fcntl.fcntl(fd,fcntl.F_SETLEASE,fcntl.F_UNLCK)
        cold={'opened':lambda p,flags:contextlib.closing(os.fdopen(os.open(p,flags),'r+b')),
              'check_file':lambda f:self.assertEqual(f.read(),b'inert source'),
              'cold_lease':lease,'check_site':lambda fd:None}
        # Case.unchanged calls the real dependent closure verifier before every phase.
        self.case=self.gate['Case'](self.root,self.binding,self.row,lambda:self.runner['managed_notebook_adapter'](self.binding),
                                    self.runner['save'],cold)
        self.case.claim(); (self.root/'vm').mkdir(mode=0o700)
        self.roots={a:b'-----BEGIN CERTIFICATE-----\n'+marker+b'\n-----END CERTIFICATE-----\n' for a,marker in
                    [('identity',b'YQ=='),('caddy',b'Yg==')]}
        self.endpoints={h:dict(authority=a,caSha256=sha(self.roots[a]),leafDerSha256=sha(h.encode())) for h,a in
                        [('auth.p0.home.arpa','identity'),('keycloak-auth.p0.home.arpa','caddy'),('notebooks.p0.home.arpa','caddy')]}
        site={'schemaVersion':1,'disposable':True,'ownerLogin':'labowner','ownerEmail':'labowner@p0.invalid',
              'subject':'00000000-0000-4000-8000-000000000009','caSha256':sha(self.roots['identity'])}
        p=self.root/'vm/site-custody.json'
        self.runner['save'](p,dict(site=site, siteId='00000000-0000-4000-8000-000000000010',
                                   policySha256=sha(self.policy),leafDerSha256=sha(b'auth.p0.home.arpa')))
        self.site=p.read_bytes()
        self.disk=self.root/'vm/site.raw'; self.disk.write_bytes(b'inert source')

    def driver(self,phase,fault='none'):
        driver=self.relay['driver'](self.identity,self.src/RUN/'test_guest_jupyter_notebook.cjs',self.root,phase,fault)
        subjects={r:f'00000000-0000-4000-8000-00000000000{i}' for i,r in enumerate(('alice','bob','outsider'))}
        # Double only namespace inspection, CA/SSL and the socket. Exercise the
        # real relay_trust host, authority, SAN and presented-leaf comparisons.
        relay,identity=self.case.notebook['managed_transport']()
        @contextlib.contextmanager
        def tls(sock,*,server_hostname):
            leaf=b'wrong' if fault=='wrong-tls' and server_hostname=='notebooks.p0.home.arpa' else server_hostname.encode()
            yield SimpleNamespace(getpeercert=lambda binary_form=False:leaf if binary_form else {'subjectAltName':[('DNS',server_hostname)]})
        def dial(addr,timeout):
            self.assertEqual(addr,('127.0.0.1',443));return contextlib.nullcontext(object())
        with patch.object(identity,'bind_namespace'),patch.object(identity,'trust_context',return_value=SimpleNamespace(wrap_socket=tls)),\
                patch.object(relay.socket,'create_connection',side_effect=dial):
            self.case.observe_managed_notebook('first-use' if phase=='install' else phase, self.policy, subjects,
                                               self.endpoints,self.roots,driver)

    def cycle(self,phase,fault='none'):
        boot='first-use' if phase=='install' else phase
        self.case.begin(boot)
        with (self.case.source_fence(self.disk) if phase=='restore' else contextlib.nullcontext()):
            if fault!='none':
                with self.assertRaises((ValueError,RuntimeError)):
                    self.driver(phase,fault)
                self.assertNotIn('notebook-'+phase+'-readback.json',self.case.records);return
            self.driver(phase,fault)
        # Exercise real v2 completion on test-only disk/identity inputs, not a mock
        # success packet. The private readback is generated by actual Hub code.
        proof=(self.root/f'notebook-{phase}-readback.json').read_bytes()
        self.case.completed(boot,sha(self.site),sha(proof+b''.join(p.read_bytes() for p in
            sorted(self.root.glob('hub-'+phase+'-*.intent')))),sha(self.disk.read_bytes()) if phase=='restore' else None)
        name={'install':'install-result.json','reboot':'reboot-check.json','restore':'restore-result.json'}[phase]
        result=json.loads((self.root/name).read_bytes()); self.assertEqual(result['notebookReadbackSha256'],sha(proof))
        return result['originalHubRecordPin']

    def test_three_phases(self):
        pin=self.cycle('install'); self.assertEqual(pin,self.cycle('reboot')); self.assertEqual(pin,self.cycle('restore'))
        self.assertEqual(self.case.index,3)
        for action in ['create','rename','execute','save','retire-bob','start-bob','quota-outsider']:
            self.assertEqual([p.name for p in self.root.glob('hub-*-'+action+'.intent')],['hub-install-'+action+'.intent'])

    def test_denied_subject(self): self.cycle('install','wrong-role')
    def test_soft_refusal(self): self.cycle('install','soft-denial')
    def test_wrong_active_document(self): self.cycle('install','landing')
    def test_other_active_tab(self):self.cycle('install');self.cycle('reboot','other-tab')
    def test_wrong_cell(self): self.cycle('install','wrong-cell')
    def test_recovery_write(self): self.cycle('install'); self.cycle('reboot','recovery-write')
    def test_private_origin_leaf_mismatch(self):
        self.cycle('install','wrong-tls');self.assertFalse((self.root/'hub-install-begin.intent').exists())
    def test_reject_rotated_origin_on_reboot(self):
        self.cycle('install');self.endpoints['notebooks.p0.home.arpa']['leafDerSha256']=sha(b'new leaf')
        self.cycle('reboot','different-trust');self.assertFalse((self.root/'hub-reboot-begin.intent').exists())
    def test_reject_different_profile(self):
        self.policy=self.policy.replace(b'P0-COMMISSION-HUB-V1',b'P0-COMMISSION-V4'); self.cycle('install','profile')
        self.assertFalse((self.root/'hub-install-begin.intent').exists())
    def test_restore_write(self):
        self.cycle('install');self.cycle('reboot');self.cycle('restore','recovery-write')
    def test_changed_raw_bytes(self): self.cycle('install'); self.cycle('reboot','changed-file')
    def test_target_cannot_replace_source(self):
        self.cycle('install'); self.cycle('reboot','target-source');self.assertFalse((self.root/'hub-reboot-begin.intent').exists())
    def test_changed_roster(self): self.cycle('install');self.cycle('reboot','swap-subjects')
    def test_lost_completion_no_replay(self):
        self.case.begin('first-use'); self.driver('install')
        with self.assertRaises(FileExistsError): self.driver('install')
        with self.assertRaises(ValueError): self.case.begin('first-use')
    def test_corrupt_install_receipt(self):
        self.cycle('install');p=self.root/'notebook-install-readback.json';p.write_bytes(p.read_bytes()+b' ')
        with self.assertRaises(ValueError):self.case.begin('reboot')
    def test_exit_failure_after_ack_cannot_settle(self):
        self.cycle('install','after-ack')
        self.assertTrue((self.root/'notebook-install-readback.json').is_file())
        with self.assertRaises(ValueError):self.case.completed('first-use',sha(self.site),sha(b'orphan'),None)

    def test_reject_nonregular_site_before_reboot_intent(self):
        self.cycle('install');site=self.root/'vm/site-custody.json';site.unlink();os.mkfifo(site,0o600)
        with self.assertRaises(ValueError):self.case.begin('reboot')
        self.assertFalse((self.root/'reboot-intent.json').exists())

    def test_fifo_is_not_a_new_receipt(self):
        self.case.begin('first-use');os.mkfifo(self.root/'notebook-install-readback.json',0o600)
        with self.assertRaises(ValueError):runpy.run_path(str(self.src/RUN/'guest_jupyter_notebook_gate.py'))['read_at'](
            self.root,'notebook-install-readback.json',sha(b'untrusted'))
        with self.assertRaises(ValueError):self.case.completed('first-use',sha(self.site),sha(b'untrusted'),None)
    def test_bounded_private_receipt_reader(self):
        read=runpy.run_path(str(self.src/RUN/'guest_jupyter_notebook_gate.py'))['read_at']
        original=self.root/'case-intent.json'; pin=self.case.records[original.name]
        for name,setup in [('hard.json',lambda p:os.link(original,p)),('link.json',lambda p:p.symlink_to(original)),
                           ('big.json',lambda p:p.write_bytes(b' ' * 16385)),('duplicate.json',lambda p:p.write_bytes(b'{"v":1,"v":2}'))]:
            p=self.root/name;setup(p)
            if name in ('big.json','duplicate.json'):p.chmod(0o600)
            with self.subTest(name=name),self.assertRaises((ValueError,OSError)):
                read(self.root,name,sha(p.read_bytes()) if name=='duplicate.json' else pin)
            p.unlink()
    def test_wrong_closure(self):
        with self.assertRaises(ValueError):self.runner['managed_notebook_adapter']({**self.binding,'sourceClosureSha256':sha(b'other')})


if __name__=='__main__': unittest.main()

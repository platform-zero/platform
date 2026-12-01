#!/usr/bin/python3
"""Offline Grafana wire and source-fence controls. All physical I/O is modeled."""
import asyncio
from contextlib import contextmanager, redirect_stdout
import importlib.util
import io
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_grafana_handoff_policy import POLICY, frame

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'image'))
try:
    spec = importlib.util.spec_from_file_location('transport', ROOT/'image/test-private-browser-transport.py')
    tr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tr)
finally:
    sys.path.pop(0)
KEY = 'grafana--workflow--web--browser'
PIN = tr.sha(POLICY)
UUID = '00000000-0000-4000-8000-000000000001'
ORIGINAL = '8'*64


class Transport(unittest.TestCase):
    def test_wire_has_distinct_opcodes_and_install_only_mail_grants(self):
        shell = tr.GUEST.read_text()
        codec = shell.split("<<'PERL'\n", 1)[1].split('\nPERL', 1)[0].encode()
        grafana = shell[shell.index('    handoff_source=/usr/libexec/p0/grafana-handoff'):]
        self.assertLess(grafana.index('sync -f "$intent"'), grafana.index('    grafana_handoff\n'))
        self.assertLess(grafana.index('    grafana_handoff\n'), grafana.index('        op=E'))
        with tempfile.TemporaryDirectory() as tmp:
            wire, handoff = (Path(tmp)/n for n in ('wire','handoff'))
            for phase, kind, mail, good in (('install','E',True,True), ('reboot','U',False,True),
                                           ('restore','U',False,True), ('install','U',False,False),
                                           ('reboot','E',True,False), ('install','E',False,False),
                                           ('restore','U',True,False), ('install','G',True,False),
                                           ('install','J',True,False)):
                with self.subTest(phase=phase,kind=kind,mail=mail):
                    payload = frame(phase,PIN)
                    wire.write_bytes(b''); handoff.write_bytes(payload)
                    proc = subprocess.run(['/usr/bin/perl','-',wire,'127.0.0.1',handoff,kind,
                                           *(['127.0.0.1'] if mail else [])], input=codec, capture_output=True,timeout=3)
                    observed = wire.read_bytes()
                    self.assertEqual(observed, (tr.HEADER.pack(kind.encode(),0,len(payload))+payload) if good else b'')
                    self.assertNotEqual(proc.returncode, 0)  # EOF after frame; no relay opened

    def test_fixed_handoff_rejects_foreign_frame_before_namespace_worker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); tr.private_file(root/'grafana-policy.original',POLICY)
            cmd=['/usr/bin/python3','-IB',str(tr.RUNNER.with_name('guest_grafana_supervisor.py')),'install',str(root/'grafana'),
                 PIN,'f'*64,'/fixture/playwright','/fixture/browser','3'*64,'-','-']
            data=frame('install',PIN)
            tr.grafana_handoff(root,'first-use',PIN,cmd,b'E',0,data)
            self.assertFalse((root/'grafana').exists())
            for op,sid,b in ((b'G',0,data),(b'J',0,data),(b'U',0,data),(b'E',1,data),
                             (b'E',0,data.replace(b'boardviewer',b'otherperson'))):
                with self.assertRaises(tr.TransportError):tr.grafana_handoff(root,'first-use',PIN,cmd,op,sid,b)
            with patch.object(tr,'namespace_setup', side_effect=AssertionError('namespace forbidden')):
                for mixed in ({'sogo':True},{'owner_delivery':True}):
                    with self.assertRaises(tr.TransportError):
                        asyncio.run(tr.isolated(root,'net',Path(cmd[8]),1,1,cmd,custody_root=root,phase='first-use',
                                                policy_sha=PIN,grafana=True,**mixed))
            with patch.object(tr.os,'getuid',return_value=1000), patch.object(tr,'new_site',side_effect=AssertionError('allocation forbidden')):
                with self.assertRaisesRegex(tr.TransportError,'live admission held'):
                    tr.launch(SimpleNamespace(grafana=True),cmd)

    def simulate(self,fault):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            image=root/'image-model'; browser=root/'browser-model'
            image.write_bytes(b'model release')
            image_pin=tr.digest(image)
            entry=runpy.run_path(str(ROOT/'qualification/runners/appliance_keycloak_case.py'))
            booted=[]; copies=[]; fences=[]; custody=[]
            def save(path,obj):
                raw=tr.record(obj)
                tr.private_file(path, raw)
                return tr.sha(raw)
            # The receipt state machine is real; only the boot, app I/O, physical disk, lease, and fsck are doubled.
            case_root=root/'case-model'; work=case_root/'vm'; source=work/'site.raw'
            case=entry['Case'](case_root,{'case':KEY,'imageSha256':image_pin,'policySha256':PIN},
                               {'assertions':['model-only'],'restoreAssertions':['model-only']},lambda:None,save,{})
            case.claim(); work.mkdir(mode=0o700); source.write_bytes(b'model stopped source')
            args=SimpleNamespace(grafana=True,grafana_image_sha256=image_pin,grafana_policy_sha256=PIN,cold_seconds=1)
            projection=tr.record({'policySha256':PIN,'bundleSha256':image_pin})
            phase_pins={name:tr.sha(name.encode()) for name in ('install','reboot','restore')}
            altered=False
            def checks(grafana, phase, pin):
                self.assertEqual((grafana,pin),(work/'grafana',tr.sha(projection)))
                return ORIGINAL,phase_pins[phase]
            broker=tr.grafana_broker(); saved=broker['recovery_inputs']; env=saved.__globals__
            def recovery(c,w):
                custody.append((c.index,bool(fences and fences[-1]=='entered')))
                if altered:
                    # Dirty previous private records are no substitute for the receipt-bound witness.
                    with patch.dict(env,checks=lambda *a:(ORIGINAL,'0'*64)):return saved(c,w)
                with patch.dict(env,checks=checks):return saved(c,w)
            def cold_copy(w,s,_):
                dest=w/'restore-model'; dest.write_bytes(s.read_bytes()); copies.append(dest)
                return dest,tr.file_identity(s),tr.digest(s)
            @contextmanager
            def source_fence(path):
                nonlocal altered
                self.assertEqual(path,source); fences.append('entered')
                if fault=='under-fence':altered=True
                try:yield
                finally:fences.append('left')
                case.fenced=True
            case.source_fence=source_fence
            complete=case.completed
            def completed(phase,*a,**kw):
                nonlocal altered
                complete(phase,*a,**kw)
                if phase=='reboot' and fault=='before-copy':altered=True
            case.completed=completed
            def boot(_args,_image,_browser,_work,disk,_uuid,commission,command,*,phase,custody_root,policy_sha):
                nonlocal altered
                self.assertIsNotNone(case.pending)
                self.assertEqual((commission,custody_root,policy_sha),(POLICY if phase=='first-use' else None,work,PIN))
                self.assertEqual(tr.private_read(work/'grafana-policy.original'),POLICY)
                self.assertEqual(disk,copies[0] if phase=='restore' else source)
                self.assertEqual(command[-2:], {'first-use':['-','-'],'reboot':[ORIGINAL,phase_pins['install']],
                                               'restore':[ORIGINAL,phase_pins['reboot']]}[phase])
                if phase=='first-use':tr.private_file(work/'site-custody.json',projection)
                if phase=='restore' and fault=='after-restore':altered=True
                booted.append(phase)
            with redirect_stdout(io.StringIO()), patch.multiple(tr,grafana_broker=lambda:dict(broker,recovery_inputs=recovery,checks=checks),
                                runner_command=lambda *_:['worker'],run_phase=boot,cold_copy=cold_copy):
                if fault:
                    with self.assertRaises((ValueError,tr.TransportError)):
                        tr.cycle(args,image,browser,work,source,UUID,POLICY,case=case)
                else:tr.cycle(args,image,browser,work,source,UUID,POLICY,case=case)
            self.assertEqual(custody,[(1,False)]*3+[(2,False)]+([] if fault=='before-copy' else [(2,True)])+
                             ([] if fault in ('before-copy','under-fence') else [(2,True)]))
            self.assertEqual(len(copies),0 if fault=='before-copy' else 1)
            self.assertEqual(booted,list(tr.PHASES[:2] if fault in ('before-copy','under-fence') else tr.PHASES))
            self.assertEqual('restore-result.json' in case.records,fault is None)

    def test_original_custody_before_allocation_and_during_restore_fence(self):
        for fault in (None,'before-copy','under-fence','after-restore'):
            with self.subTest(fault=fault):self.simulate(fault)


if __name__=='__main__':unittest.main()

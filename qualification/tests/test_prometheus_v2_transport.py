#!/usr/bin/env python3
"""Offline shared-cycle and guest framing controls; no image, site or VM."""
import contextlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'image'))
spec=importlib.util.spec_from_file_location('transport',ROOT/'image/test-private-browser-transport.py')
tr=importlib.util.module_from_spec(spec);spec.loader.exec_module(tr)
POLICY=b'opaque-prometheus-control-policy'
PIN=tr.sha(POLICY)
UUID='00000000-0000-4000-8000-000000000001'
CERT=b'-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n'
HEX=b'a'*64+b'\n'


class Transport(unittest.TestCase):
    def test_observer_frame_order_and_recovery_passes_no_credentials(self):
        shell=(ROOT/'image/tests/private-browser-transport.sh').read_text()
        codec=shell.split("<<'PERL'\n",1)[1].split('\nPERL',1)[0]
        self.assertLess(shell.index('sync -f "$metrics_export"'),shell.index('owner-access keycloak'))
        self.assertLess(shell.index('sync -f "$metrics_export"'),shell.index('owner-access "prometheus-excluded-$slot"'))
        header=UUID.encode()+b'\n'+HEX*3
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); opts=[base/x for x in ('wire','handoff','pins','mail','metrics')]
            wire,handoff,pins,mail,metrics=opts
            for kind,extra,expected in (('I',HEX*2,b'IPAQ'),('V',b'',b'VPQ'),('V',HEX,b'VP'),('I',b'',b'IPA')):
                base_payload=UUID.encode()+b'\n'+HEX*2+UUID.encode()+b'\n'+CERT
                if kind=='I': base_payload=HEX+base_payload
                for f, data in zip(opts,(b'',base_payload,HEX*3+CERT,HEX*2+CERT,header+extra),strict=True): f.write_bytes(data)
                argv=['/usr/bin/perl','-',wire,'127.0.0.1',handoff,kind,pins,*(['127.0.0.1',mail] if kind=='I' else ['','']),metrics]
                subprocess.run(argv,input=codec.encode(),capture_output=True,timeout=3)
                packets=wire.read_bytes(); seen=bytearray()
                while packets:
                    seen.extend(packets[:1]); self.assertEqual(packets[1:5],bytes(4))
                    size=int.from_bytes(packets[5:9],'big'); payload=packets[9:9+size]
                    if packets[:1]==b'Q':self.assertEqual(payload,header+extra)
                    packets=packets[9+size:]
                self.assertEqual(seen,expected)

    def simulate(self, fault):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); image=root/'image'; source=root/'disk'; browser=root/'browser'
            image.write_bytes(b'image-placeholder'); source.write_bytes(b'disk-placeholder')
            tr.private_file(root/'site-custody.json',b'custody-placeholder')
            case=SimpleNamespace(binding={'case':'prometheus--workflow--web--browser','policySha256':PIN,'privateOwnerDelivery':True},
                                 image_sha=tr.digest(image),original=tr.sha(b'custody-placeholder'),records={})
            args=SimpleNamespace(prometheus=True,account_ui_readback=True,private_owner_mail=True,cold_seconds=1,boot_seconds=1,runner_seconds=1)
            boots=[]; receipts=[]; copies=[]; seen=[]; fenced=False; changed=False
            window='b'*64; delivery='c'*64
            def check(case_,work):
                self.assertIs(case_,case); self.assertEqual(work,root)
                seen.append(('check',len(receipts),fenced))
                if changed: raise ValueError('original custody changed')
                return ('projection','owner','trust')
            def complete(phase,site,witness,cold,**kw):
                nonlocal changed
                self.assertEqual(kw,dict(delivery=delivery,prometheus=window)); self.assertEqual(site,case.original)
                self.assertEqual(cold,tr.digest(source) if phase=='restore' else None)
                receipts.append(phase)
                if phase=='reboot' and fault=='before-copy': changed=True
            case.completed=complete;case.begin=lambda phase: None
            def copy(directory, src, seconds):
                self.assertEqual(src,source);dest=directory/'restored';dest.write_bytes(src.read_bytes());copies.append(dest)
                return dest,tr.file_identity(src),tr.digest(src)
            @contextlib.contextmanager
            def fence(src):
                nonlocal fenced,changed
                self.assertEqual(src,source);fenced=True
                if fault=='under-fence':changed=True
                try:yield
                finally:fenced=False
            case.source_fence=fence
            @contextlib.contextmanager
            def supervise(case_,phase,work,budget):
                self.assertEqual(fenced,phase=='restore');out=[];yield (42,out)
                witness=hex(1+tr.PHASES.index(phase))[2:]*64
                case.records['prometheus-'+phase+'.checked.json']=witness
                case.records['prometheus-original-window.json']=window
                out.extend((witness,window))
            def boot(args,image,browser,phase_dir,disk,uuid,commission,command,*,phase,custody_root,policy_sha,metrics_fd):
                boots.append(phase)
                self.assertEqual((commission,disk,metrics_fd,policy_sha),(POLICY if phase=='first-use' else None,
                    copies[0] if phase=='restore' else source,42,PIN))
            broker={'supervise':supervise,'recovery_inputs':check,'checked_inputs':lambda *_:('projection','owner','trust')}
            with patch.multiple(tr,metrics_broker=lambda:broker,runner_command=lambda *_:['worker'],run_phase=boot,cold_copy=copy,
                                checked_witness=lambda *_,**kw:None,fixture_fingerprints=lambda work,phases:tuple(phases),
                                checked_delivery=lambda *_:delivery):
                if fault:
                    with self.assertRaises(tr.TransportError):tr.cycle(args,image,browser,root,source,UUID,POLICY,case=case)
                else:tr.cycle(args,image,browser,root,source,UUID,POLICY,case=case)
            self.assertEqual(seen,[('check',1,False),('check',1,False),('check',2,False)] +
                             ([] if fault=='before-copy' else [('check',2,True)]))
            self.assertEqual(len(copies),0 if fault=='before-copy' else 1)
            self.assertEqual(boots,list(tr.PHASES[:2] if fault else tr.PHASES))
            self.assertEqual(receipts,boots)

    def test_recheck_before_restore_allocation_and_under_fence(self):
        for fault in (None,'before-copy','under-fence'):
            with self.subTest(fault=fault):self.simulate(fault)


if __name__=='__main__':
    unittest.main()

#!/usr/bin/env python3
"""SOGo lifecycle wiring controls; no VM, network, credential source or held site."""
import contextlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_guest_sogo import S, original, PEOPLE, NONCE, DAY

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'image'))
spec = importlib.util.spec_from_file_location('transport', ROOT/'image/test-private-browser-transport.py')
tr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tr)
POLICY = b'opaque-sogo-control-policy'
PIN = tr.sha(POLICY)
UUID = '00000000-0000-4000-8000-000000000001'
CA = b'-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n'
HEADER = f'{UUID}\n{PIN}\n{"d"*64}\n'.encode()+CA
ACTORS = ''.join(x+'\n' for x in PEOPLE.values()).encode()
BINDING = S['unpack'](HEADER,'restore',PIN)[0]
SITE = tr.sha(S['wire'](BINDING))


class Transport(unittest.TestCase):
    def test_guest_and_host_reject_cross_service_or_secret_recovery_frames(self):
        shell = (ROOT/'image/tests/private-browser-transport.sh').read_text()
        codec = shell.split("<<'PERL'\n", 1)[1].split('\nPERL', 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp); wire = base/'wire'; frame = base/'handoff'
            for op, body, accepted in ((b'G',HEADER+ACTORS,True),(b'B',HEADER,True),
                                       (b'B',HEADER+ACTORS,False),(b'G',HEADER,False),(b'J',HEADER,False)):
                wire.write_bytes(b''); frame.write_bytes(body)
                subprocess.run(['/usr/bin/perl','-',wire,'127.0.0.1',frame,op.decode()], input=codec.encode(),
                               capture_output=True, timeout=3)
                self.assertEqual(wire.read_bytes(),op+bytes(4)+len(body).to_bytes(4,'big')+body if accepted else b'')
            tr.sogo_handoff(base,'first-use',PIN,b'G',0,HEADER+ACTORS)
            self.assertFalse((base/'sogo').exists())
            tr.private_file(base/'site-custody.json',S['wire'](BINDING))
            tr.sogo_handoff(base,'restore',PIN,b'B',0,HEADER)
            for op, sid, body in ((b'J',0,HEADER),(b'B',1,HEADER),(b'B',0,HEADER+ACTORS),
                                  (b'B',0,HEADER.replace(b'd'*64,b'e'*64))):
                with self.assertRaises(tr.TransportError): tr.sogo_handoff(base,'restore',PIN,op,sid,body)
            with self.assertRaises(tr.TransportError): tr.sogo_handoff(base,'first-use',PIN,b'G',0,HEADER+ACTORS)

    def simulate(self, fault):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); image=root/'medium'; source=root/'source'; browser=root/'browser'
            image.write_bytes(b'medium-placeholder'); source.write_bytes(b'disk-placeholder')
            case=SimpleNamespace(binding={'case':'sogo--workflow--web--browser','policySha256':PIN},
                                 image_sha=tr.digest(image), original=None)
            args=SimpleNamespace(sogo=True,sogo_policy_sha256=PIN,cold_seconds=1)
            boots=[]; receipts=[]; allocations=[]; fences=[]
            profile=root/'sogo'
            def save(name,value): tr.private_file(profile/name,S['wire'](value))
            record=dict(original(),site=SITE); original_pin=tr.sha(S['wire'](record))
            def complete(phase,site,witness,cold,*,sogo):
                self.assertEqual((site,sogo),(SITE,original_pin))
                if case.original is None: case.original=site
                self.assertEqual(cold,tr.digest(source) if phase=='restore' else None)
                receipts.append(witness)
                if phase=='reboot' and fault=='before-copy': (root/'site-custody.json').write_bytes(b'replacement')
            case.completed=complete; case.begin=lambda phase: None
            def copy(directory, src, seconds):
                dest=directory/'restored'; dest.write_bytes(src.read_bytes()); allocations.append(dest)
                return dest,tr.file_identity(src),tr.digest(src)
            @contextlib.contextmanager
            def fence(src):
                self.assertEqual(src,source); fences.append(src)
                if fault=='under-fence': (profile/'compose.intent').write_bytes(b'changed')
                yield
            case.source_fence=fence
            def boot(args,image,browser,phase_dir,disk,uuid,commission,command,*,phase,custody_root,policy_sha):
                boots.append(phase); first=phase=='first-use'; name=tr.SEARCH_PHASE[phase]
                self.assertEqual((commission,disk),(POLICY if first else None, allocations[0] if phase=='restore' else source))
                tr.sogo_handoff(root,phase,PIN,b'G' if first else b'B',0,HEADER+ACTORS if first else HEADER)
                if first:
                    profile.mkdir(mode=0o700); tr.private_file(root/'site-custody.json',S['wire'](BINDING))
                    save('actors.json',PEOPLE); save('original.json',record)
                    save('custody.json',dict(binding=BINDING,nonce=NONCE,day=DAY,credentialPin=tr.sha(S['wire'](PEOPLE))))
                    for a in S['ACTIONS']: save(a+'.intent',dict(action=a,site=SITE,nonce=NONCE,phase='install'))
                intent=dict(phase=name,site=SITE,nonce=NONCE,day=DAY,original=None if first else original_pin)
                save(name+'.intent',intent)
                save(name+'.witness',dict(phase=name,site=SITE,originalSha256=original_pin,intentSha256=tr.sha(S['wire'](intent))))
            with patch.object(tr,'runner_command',return_value=['worker']), patch.object(tr,'run_phase',side_effect=boot), patch.object(tr,'cold_copy',side_effect=copy):
                if fault:
                    with self.assertRaises(tr.TransportError): tr.cycle(args,image,browser,root,source,UUID,POLICY,case=case)
                else: tr.cycle(args,image,browser,root,source,UUID,POLICY,case=case)
            self.assertEqual(boots,list(tr.PHASES[:2] if fault else tr.PHASES))
            self.assertEqual(len(receipts),2 if fault else 3)
            self.assertEqual((len(allocations),len(fences)),(0,0) if fault=='before-copy' else (1,1))

    def test_verify_original_before_allocation_and_again_under_fence(self):
        for fault in (None,'before-copy','under-fence'):
            with self.subTest(fault=fault): self.simulate(fault)


if __name__ == '__main__':
    unittest.main()

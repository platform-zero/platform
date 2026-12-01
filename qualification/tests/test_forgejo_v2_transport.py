#!/usr/bin/env python3
"""Offline Forgejo frame and shared cycle controls. No VM, browser or site I/O."""
import contextlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'image'), str(ROOT/'qualification/runners')]
import guest_forgejo_worker as worker

spec = importlib.util.spec_from_file_location('transport', ROOT/'image/test-private-browser-transport.py')
tr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tr)
POLICY = b'opaque-forgejo-control-policy'
PIN = tr.sha(POLICY)
SITE = '00000000-0000-4000-8000-000000000001'
CA = b'-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n'
HEADER = f'{SITE}\n{PIN}\n{"d"*64}\n'.encode()+CA
ACTORS = b''.join(f'login={login}\ninitial-password={c*64}\n'.encode() for login,c in zip(worker.NAMES.values(), 'abc'))
RECORD = dict(worker.NAMES, repository='shift-'+'b'*32, title='Shift check '+'b'*32,
    body='Handoff note '+'b'*32, comment='Reviewed note '+'b'*32, access='write', issue='1', issueId='3', commentId='5')


class Transport(unittest.TestCase):
    def test_literal_frame_and_credential_free_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tr.forgejo_handoff(root, 'first-use', PIN, b'J', 0, HEADER+ACTORS)
            self.assertEqual(list((root/'forgejo').iterdir()), [])
            self.assertNotIn(ACTORS, (root/'site-custody.json').read_bytes())
            for phase in ('reboot', 'restore'):
                tr.forgejo_handoff(root, phase, PIN, b'K', 0, HEADER)
                for op, sid, data in ((b'J', 0, HEADER), (b'K', 1, HEADER), (b'K', 0, HEADER+ACTORS),
                                      (b'K', 0, HEADER.replace(b'd'*64, b'e'*64))):
                    with self.assertRaises(tr.TransportError): tr.forgejo_handoff(root, phase, PIN, op, sid, data)
            with self.assertRaises(tr.TransportError): tr.forgejo_handoff(root, 'first-use', PIN, b'J', 0, HEADER+ACTORS)

    def test_guest_codec_frames_only_native_envelope(self):
        shell = (ROOT/'image/tests/private-browser-transport.sh').read_text()
        codec = shell.split("<<'PERL'\n", 1)[1].split('\nPERL', 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            wire = base/'wire'; data = base/'handoff'
            for op, body, expected in (('J', HEADER+ACTORS, True), ('K', HEADER, True),
                                       ('K', HEADER+ACTORS, False), ('J', HEADER, False)):
                wire.write_bytes(b''); data.write_bytes(body)
                subprocess.run(['/usr/bin/perl','-',wire,'127.0.0.1',data,op], input=codec.encode(),
                               capture_output=True, timeout=2)
                raw = wire.read_bytes()
                if expected:
                    self.assertEqual(raw, op.encode()+bytes(4)+len(body).to_bytes(4,'big')+body)
                else:
                    self.assertEqual(raw, b'')

    def simulate(self, fault=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); image=root/'image'; source=root/'site.raw'; browser=root/'browser'
            image.write_bytes(b'image-placeholder'); source.write_bytes(b'disk-placeholder')
            model = SimpleNamespace(binding={'case':'forgejo--workflow--web--browser','policySha256':PIN},
                                    image_sha=tr.digest(image), original=None)
            phases=[]; allocated=[]; completed=[]; held=[]
            def finish(phase, identity, witness, cold, *, forgejo):
                self.assertEqual(forgejo, original)
                if model.original is None: model.original=identity
                self.assertEqual(model.original, identity)
                self.assertEqual(cold, tr.digest(source) if phase=='restore' else None)
                completed.append(witness)
            model.completed=finish; model.begin=lambda phase: phases.append(phase)
            args=SimpleNamespace(forgejo=True,forgejo_policy_sha256=PIN,cold_seconds=1)
            def copy(directory, src, seconds):
                redir=directory/'restored.raw'; redir.write_bytes(source.read_bytes()); allocated.append(redir)
                return redir,tr.file_identity(source),tr.digest(source)
            @contextlib.contextmanager
            def fence(src):
                self.assertEqual(src,source); held.append(src)
                if fault=='inside-fence':
                    (root/'forgejo'/'forgejo-comment.intent').write_bytes(b'changed')
                yield
            model.source_fence=fence
            def boot(args, image, browser, work, disk, uuid, commission, command, *, phase, custody_root, policy_sha):
                first=phase=='first-use'; current=tr.SEARCH_PHASE[phase]
                self.assertEqual((disk,commission, command[-1]), (source if phase!='restore' else allocated[0],
                    POLICY if first else None, '-' if first else original))
                tr.forgejo_handoff(root, phase, PIN, b'J' if first else b'K', 0, HEADER+ACTORS if first else HEADER)
                with worker.guest.fixture(root/'forgejo') as fd:
                    if first:
                        worker.save(fd,'install.original',original_body)
                        for role,pw in passwords.items(): worker.save(fd, role+'.replacement',pw)
                        for action in worker.ACTIONS:
                            worker.save(fd,'forgejo-'+action+'.intent',f'forgejo-install-v1\n{action}\n'.encode())
                    worker.save(fd, current+'.attempt', worker.encode(dict(binding=binding,sourcePin=None if first else original)))
                    worker.save(fd, current+'.readback', worker.readback(fd,current,binding,original))
                if phase=='reboot' and fault=='before-copy':
                    # Mutate after the host has successfully checked reboot, before RESTORE sees it.
                    inner_finish = model.completed
                    def changed_after_reboot(*xs, **kw):
                        inner_finish(*xs, **kw)
                        (root/'site-custody.json').write_bytes(b'changed')
                    model.completed=changed_after_reboot
            passwords={role:c.encode()*64 for role,c in zip(worker.NAMES,'def')}
            binding=worker.unpack(HEADER,'reboot',PIN)[0]
            original_body=worker.encode(dict(binding=binding,record=RECORD,replacementHashes={k:tr.sha(v) for k,v in passwords.items()}))
            original=tr.sha(original_body)
            with patch.object(tr,'runner_command',return_value=['worker']), patch.object(tr,'run_phase',side_effect=boot), patch.object(tr,'cold_copy',side_effect=copy):
                if fault:
                    with self.assertRaises(tr.TransportError): tr.cycle(args,image,browser,root,source,SITE,POLICY,case=model)
                else:
                    tr.cycle(args,image,browser,root,source,SITE,POLICY,case=model)
            self.assertEqual(len(completed),2 if fault else 3)
            self.assertEqual(len(allocated),0 if fault=='before-copy' else 1)
            self.assertEqual(len(held),0 if fault=='before-copy' else 1)
            self.assertEqual(len(phases),2 if fault=='before-copy' else 3)

    def test_shared_cycle_checks_before_copy_and_inside_fence(self):
        for fault in (None, 'before-copy', 'inside-fence'):
            with self.subTest(fault=fault): self.simulate(fault)


if __name__ == '__main__':
    unittest.main()

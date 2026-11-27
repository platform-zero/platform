"""Source-only synthetic unit cases; never service or qualification evidence."""
import json
import hashlib
import os
from pathlib import Path
import stat
import tempfile
import threading
import time
import unittest
from native_control import NativeCaseControl


class NativeCaseControlTest(unittest.TestCase):
    def owner_gate(self, root):
        invocation = 'case-01234567-89ab-cdef-0123-456789abcdef'
        intent = json.dumps({'invocationId': invocation, 'binding': {'phase': 'INSTALL'}},
                            separators=(',', ':')).encode()
        context = b'{}'
        for name, value in (('intent.json', intent), ('context.json', context)):
            path = root / name
            path.write_bytes(value)
            path.chmod(0o600)
        gate = {'schemaVersion': 2, 'invocationId': invocation, 'mode': 'HOST_NATIVE',
                'caseIntentSha256': hashlib.sha256(intent).hexdigest(),
                'contextSha256': hashlib.sha256(context).hexdigest(), 'client': None,
                'ingress': None, 'sourceStopped': None, 'privateReadiness': None}
        path = root / 'qualification-case-gate.json'
        path.write_text(json.dumps(gate, separators=(',', ':')))
        path.chmod(0o600)

    def test_bound_ack_and_no_replay_after_lost_ack(self):
        with tempfile.TemporaryDirectory(prefix='native-spool-unit-') as temp:
            root = Path(temp)
            root.chmod(0o700)
            for name in ('control-requests', 'control-results'):
                (root / name).mkdir(mode=0o700)
            self.owner_gate(root)
            control = NativeCaseControl(root, 'case-01234567-89ab-cdef-0123-456789abcdef', 1)
            with self.assertRaises(TimeoutError):
                control.call('PROVIDER', {'typedUnitRequest': 1})
            self.assertTrue((root / 'control-requests/00000001.json').exists())
            self.assertEqual(0, (root / 'control-requests/00000001.ready').stat().st_size)
            with self.assertRaises(ValueError):
                control.call('PROVIDER', {'typedUnitRequest': 1})
            self.assertFalse((root / 'control-requests/00000002.json').exists())

    def test_partial_result_does_not_publish_before_zero_byte_ready(self):
        with tempfile.TemporaryDirectory(prefix='native-spool-partial-') as temp:
            root = Path(temp); root.chmod(0o700)
            for name in ('control-requests', 'control-results'):
                (root / name).mkdir(mode=0o700)
            self.owner_gate(root)
            invocation = 'case-01234567-89ab-cdef-0123-456789abcdef'
            control = NativeCaseControl(root, invocation, 3)
            responses = []
            thread = threading.Thread(target=lambda: responses.append(control.call('PROVIDER', {'action': 'unit'})))
            thread.start()
            request_marker = root / 'control-requests/00000001.ready'
            for _ in range(100):
                if request_marker.exists(): break
                time.sleep(.01)
            self.assertTrue(request_marker.exists())
            digest = hashlib.sha256((root / 'control-requests/00000001.json').read_bytes()).hexdigest()
            result = {'schemaVersion': 1, 'invocationId': invocation, 'sequence': 1,
                      'family': 'PROVIDER', 'requestSha256': digest, 'result': {'unit': True}}
            raw = json.dumps(result, separators=(',', ':')).encode()
            result_path = root / 'control-results/00000001.json'
            with result_path.open('wb') as writer:
                writer.write(raw[:7]); writer.flush(); os.fsync(writer.fileno())
                time.sleep(.08)
                self.assertTrue(thread.is_alive())  # Partial JSON is not an ACK.
                writer.write(raw[7:]); writer.flush(); os.fsync(writer.fileno())
            result_path.chmod(0o600)
            marker = root / 'control-results/00000001.ready'
            marker.write_bytes(b''); marker.chmod(0o600)
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
            self.assertEqual([{'unit': True}], responses)

    def test_gate_proof_cannot_redirect_to_an_absolute_owner_file(self):
        with tempfile.TemporaryDirectory(prefix='native-gate-unit-') as temp:
            root = Path(temp); root.chmod(0o700)
            for name in ('control-requests', 'control-results'):
                (root / name).mkdir(mode=0o700)
            self.owner_gate(root)
            proofs = root / 'owner-proofs'; proofs.mkdir(mode=0o700)
            source = proofs / 'ingress-intent.json'
            source.write_bytes(b'original case-only nonsecret intent'); source.chmod(0o600)
            gate_path = root / 'qualification-case-gate.json'
            gate = json.loads(gate_path.read_text())
            gate['ingress'] = {'path': 'owner-proofs/ingress-intent.json',
                               'sha256': hashlib.sha256(source.read_bytes()).hexdigest()}
            gate_path.write_text(json.dumps(gate, separators=(',', ':'))); gate_path.chmod(0o600)
            NativeCaseControl(root, gate['invocationId'])
            gate['ingress']['path'] = str(source)
            gate_path.write_text(json.dumps(gate, separators=(',', ':'))); gate_path.chmod(0o600)
            with self.assertRaises(ValueError): NativeCaseControl(root, gate['invocationId'])

    def test_wrong_family_and_unowned_dir_refuse_before_request(self):
        with tempfile.TemporaryDirectory(prefix='native-spool-unit-') as temp:
            root = Path(temp)
            root.chmod(0o700)
            (root / 'control-requests').mkdir(mode=0o700)
            (root / 'control-results').mkdir(mode=0o700)
            self.owner_gate(root)
            control = NativeCaseControl(root, 'case-01234567-89ab-cdef-0123-456789abcdef')
            with self.assertRaises(ValueError): control.call('SHELL', {'command': 'echo'})
            control.deadline = time.monotonic() - 1
            with self.assertRaises(TimeoutError): control.call('PROVIDER', {'action': 'unit'})
            self.assertFalse((root / 'control-requests/00000001.json').exists())
            (root / 'control-results').chmod(0o755)
            with self.assertRaises(ValueError):
                NativeCaseControl(root, 'case-01234567-89ab-cdef-0123-456789abcdef')


if __name__ == '__main__': unittest.main()

"""Host adapter contract tests using a local socketpair; never VM receipts."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import socket
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

from failure_steps import HA_HANDOFF
from pair import CaseFailure, FixtureConflict
from shared_vm import Session, admit, expected_handoff, verify_private_lan


class AdmissionTests(unittest.TestCase):
    def test_requires_40_gib_available_and_keeps_disk_floor(self):
        for memory_mib, disk_mib, accepted in (
            (40 * 1024, 178 * 1024, True),
            (40 * 1024 - 1, 178 * 1024, False),
            (40 * 1024, 178 * 1024 - 1, False),
        ):
            with self.subTest(memory_mib=memory_mib, disk_mib=disk_mib), \
                    patch('shared_vm.Path.read_text', return_value=f'MemTotal: 65536000 kB\nMemAvailable: {memory_mib * 1024} kB\n'), \
                    patch('shared_vm.shutil.disk_usage', return_value=SimpleNamespace(free=disk_mib * 2**20)):
                if accepted:
                    admit(Path('/unused'))
                else:
                    with self.assertRaisesRegex(RuntimeError, 'host cannot admit full site'):
                        admit(Path('/unused'))


class WireTests(unittest.TestCase):
    def setUp(self):
        host, guest = socket.socketpair()
        self.enterContext(host)
        self.guest = self.enterContext(guest)
        self.private = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.session = Session(host, self.private, 10443, 12993)

    def test_ready_accepts_only_guest_uuid(self):
        site = uuid.uuid4()
        self.guest.sendall(f'firmware\r\nFULL-START\nFULL-SITE {site}\n'.encode())
        self.session.ready()
        self.assertEqual(self.session.site_id, str(site))

    def test_unknown_diagnostic_is_not_echoed(self):
        self.guest.sendall(b'FULL-START\nFULL-DIAG synthetic-private-value\n')
        log = StringIO()
        with redirect_stdout(log), self.assertRaisesRegex(RuntimeError, 'unexpected boot diagnostic'):
            self.session.ready()
        self.assertNotIn('synthetic-private-value', log.getvalue())
        self.assertFalse(hasattr(self.session, 'site_id'))

    def test_eof_deadline_and_failed_ack_disable_the_wire(self):
        self.guest.sendall(b'FULL-CASE 0\n')
        self.guest.close()
        with self.assertRaisesRegex(RuntimeError, 'acknowledgment failed'):
            self.session.advance(0, True)
        self.assertFalse(self.session.usable)
        self.session.usable = True
        with self.assertRaisesRegex(RuntimeError, 'framing'):
            self.session.line(time.monotonic()+2)
        self.assertFalse(self.session.usable)
        self.session.usable = True
        with self.assertRaisesRegex(RuntimeError, 'timeout'):
            self.session.line(0)
        self.assertFalse(self.session.usable)

    def test_order_mismatch_never_dispatches(self):
        self.guest.sendall(b'FULL-CASE 4\n'); self.guest.setblocking(False)
        with self.assertRaisesRegex(RuntimeError, 'case order'):
            self.session.advance(3, True)
        self.assertFalse(self.session.usable)
        with self.assertRaises(BlockingIOError): self.guest.recv(4)

    def test_refusal_matches_index_without_client_dispatch(self):
        for i, (wire, reason) in enumerate([('blocked-owner','site-owner'),('blocked-first-use','shared-first-use')]):
            self.guest.sendall(f'FULL-CASE {i}\nP0-OBSERVER-STARTED\nFULL-END {i} {wire}\n'.encode())
            with self.assertRaises(FixtureConflict) as caught:
                with self.session.handoff(i,'sogo-sso'): self.fail('forbidden dispatch')
            self.assertEqual(caught.exception.args,(reason,))
            self.assertEqual(list(self.private.iterdir()),[])

    def test_wrong_index_partial_offer_or_failed_frame_not_an_admission_refusal(self):
        for prefix,frame in [(b'',b'FULL-END 1 blocked-owner'),(b'ITEM owner-issuer eA==\n',b'FULL-END 0 blocked-first-use'),
                             (b'FAILED line 1\n',b'FULL-END 0 blocked-owner'),(b'',b'FULL-END 0 private-synthetic-value')]:
            self.guest.sendall(b'FULL-CASE 0\n'+prefix+frame+b'\n')
            with self.assertRaisesRegex(RuntimeError,'^guest fixture failed before handoff$'):
                with self.session.handoff(0,'sogo-sso'): self.fail('invalid dispatch')
            self.assertEqual(list(self.private.iterdir()),[])

    def test_ha_preoffer_steps_are_case_specific(self):
        self.guest.sendall(b'FULL-CASE 0\nP0-OBSERVER-STARTED\nFULL-END 0 ha-subject-store\n')
        with self.assertRaises(CaseFailure) as caught:
            with self.session.handoff(0,'homeassistant-sso'): self.fail('invalid dispatch')
        self.assertEqual(caught.exception.args,('fixture-handoff','ha-subject-store'))
        self.assertEqual(list(self.private.iterdir()),[])
        for suite, prefix, marker in [('sogo-sso',b'',b'ha-subject-store'),
                ('homeassistant-sso',b'FAILED line 1\n',b'ha-image'),
                ('homeassistant-sso',b'',b'ha-not-in-vocabulary')]:
            self.guest.sendall(b'FULL-CASE 0\n'+prefix+b'FULL-END 0 '+marker+b'\n')
            with self.assertRaisesRegex(RuntimeError,'^guest fixture failed before handoff$'):
                with self.session.handoff(0,suite): self.fail('invalid dispatch')

    def test_ha_service_status_categories_are_preoffer_only(self):
        labels = [label for label in HA_HANDOFF if label.startswith('ha-service-')]
        self.assertEqual(set(labels), {'ha-service-'+suffix for suffix in (
            'inactive','oom','signal','exit','timeout','dependency','clean-exit',
            'disk','db','permission','tls','memory','config')})
        for label in labels:
            with self.subTest(label=label):
                self.guest.sendall(f'FULL-CASE 0\nFULL-END 0 {label}\n'.encode())
                with self.assertRaises(CaseFailure) as caught:
                    with self.session.handoff(0,'homeassistant-sso'): self.fail('invalid dispatch')
                self.assertEqual(caught.exception.args,('fixture-handoff',label))

    def offer(self, suite, trailer):
        self.guest.sendall(b'FULL-CASE 0\n' + b''.join(
            b'ITEM '+name.encode()+b' eA==\n' for name in sorted(expected_handoff(suite))
        ) + b'READY\n' + trailer + b'FULL-END 0 ok\n')

    def test_board_diagnostic_refines_only_the_failed_setup_callback(self):
        for failed_step, expected in [('setup-callback','setup-binding'),('viewer-readback','viewer-readback')]:
            self.offer('planka-sso', b'BOARD-SETUP binding\n')
            with patch('shared_vm.install_site_trust'), self.assertRaises(CaseFailure) as caught:
                with self.session.handoff(0, 'planka-sso'):
                    raise CaseFailure('client-exit',failed_step)
            self.assertEqual(caught.exception.args,('client-exit',expected))
            self.assertEqual(self.guest.recv(9,socket.MSG_WAITALL),b'run\ndone\n')

    def reject_board_diagnostic(self, payload):
        self.offer('planka-sso',payload)
        with patch('shared_vm.install_site_trust'), self.assertRaisesRegex(RuntimeError, 'board diagnostic'):
            with self.session.handoff(0,'planka-sso'):
                pass
        self.assertEqual(self.guest.recv(9,socket.MSG_WAITALL),b'run\ndone\n')

    def test_board_diagnostic_rejects_unknown_payload(self):
        self.reject_board_diagnostic(b'BOARD-SETUP private-value\n')

    def test_board_diagnostic_rejects_duplicate_payload(self):
        self.reject_board_diagnostic(b'BOARD-SETUP issuer\nBOARD-SETUP binding\n')

    def test_terminal_guest_preoffer_failure_is_case_bound(self):
        self.guest.sendall(b'FULL-CASE 0\nFULL-END 0 qbt-guest-nic\n')
        with self.assertRaises(CaseFailure) as caught:
            with self.session.handoff(0,'qbt-terminal'): self.fail('invalid dispatch')
        self.assertEqual(caught.exception.args,('fixture-handoff','qbt-guest-nic'))
        self.assertEqual(self.guest.recv(4,socket.MSG_WAITALL),b'run\n')

    def test_forgejo_requires_native_witness(self):
        self.offer('forgejo-sso', b'')
        with patch('shared_vm.install_site_trust'), self.assertRaises(CaseFailure) as failure:
            with self.session.handoff(0, 'forgejo-sso') as env:
                self.assertTrue((Path(env['PW_SITE'])/'forgejo-subs').exists())
        self.assertEqual(failure.exception.args,('handoff-close','missing-guest-witness'))
        self.assertEqual(list(self.private.iterdir()), [])

    def test_kopia_witness_must_match_browser_receipt(self):
        self.offer('kopia-sso', b'KOPIA-VERIFIED '+b'a'*32+b' '+b'c'*64+b'\n')
        with patch('shared_vm.install_site_trust'), self.assertRaisesRegex(RuntimeError, 'independent guest readback'):
            with self.session.handoff(0, 'kopia-sso') as env:
                (Path(env['PW_SITE'])/'kopia-receipt-id').write_bytes(b'b'*32)
        self.assertEqual(list(self.private.iterdir()), [])

    def test_public_crl_is_only_handed_to_matrix_and_call_suites(self):
        self.session.public_edge=10444;self.session.domain_port=10445
        self.session.domain_crl=self.private/'issuer-crl.json'
        for suite, witness, expect in [('element-sso',b'MAS-LINKED\n',True),('element',b'',True),('sogo-sso',b'',False)]:
            self.offer(suite,witness)
            with self.session.handoff(0,suite) as env:
                self.assertEqual(env['PW_REAL_DOMAIN'],'yes')
                self.assertEqual(env.get('PW_DOMAIN_CRL'),str(self.session.domain_crl) if expect else None)
            self.assertEqual(self.guest.recv(4,socket.MSG_WAITALL),b'run\n')

    def test_explicit_failure_is_not_overridden_by_ok(self):
        self.offer('element-sso', b'FAILED line 12\nMAS-LINKED\n')
        with patch('shared_vm.install_site_trust'), self.assertRaisesRegex(RuntimeError, 'independent guest readback'):
            with self.session.handoff(0, 'element-sso'):
                pass

    def test_duplicate_witness_is_not_two_observations(self):
        self.offer('element-sso', b'MAS-LINKED\nMAS-LINKED\n')
        with patch('shared_vm.install_site_trust'), self.assertRaisesRegex(RuntimeError, 'duplicate guest witness'):
            with self.session.handoff(0, 'element-sso'):
                pass

    def test_guest_witness_does_not_mask_client_failure(self):
        self.offer('element-sso', b'MAS-LINKED\n')
        with patch('shared_vm.install_site_trust'), self.assertRaisesRegex(ValueError, 'client failed'):
            with self.session.handoff(0, 'element-sso'):
                raise ValueError('client failed')
        self.assertEqual(list(self.private.iterdir()), [])

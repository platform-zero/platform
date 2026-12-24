"""Host adapter contract tests using a local socketpair; never VM receipts."""
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import socket
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

from failure_steps import HA_HANDOFF, known_handoff_step
from pair import CaseFailure, FixtureConflict
from shared_vm import Session, admit, expected_handoff, verify_private_lan


class AdmissionTests(unittest.TestCase):
    def test_site_scratch_boundary(self):
        scratch = Path('/unused')
        space = SimpleNamespace(free=178 << 30)
        with patch('shared_vm.shutil.disk_usage', return_value=space), patch.object(Path, 'read_text') as read:
            admit(scratch, elastic=False)
            space.free -= 1
            with self.assertRaisesRegex(RuntimeError, 'host cannot admit full site .*disk'):
                admit(scratch, elastic=False)
            read.assert_not_called()


class WireTests(unittest.TestCase):
    def setUp(self):
        self.connect()

    def connect(self):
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

    def receipt(self, env, value=b'21', name='draft.uid'):
        path = Path(env['PW_SITE'])/name
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as out:
            out.write(value)
        return path

    def test_draft_readback_compares_only_the_exact_saved_uid(self):
        for state in ('single','deleted-unseen','deleted-seen'):
            self.session.timeline=Mock()
            self.offer('sogo-sso',f'SOGO-DRAFT 21 {state}\n'.encode())
            with patch('shared_vm.install_site_trust'), self.session.handoff(0,'sogo-sso') as env:
                self.assertEqual(env['PW_DRAFT_WITNESS'],'1')
                self.receipt(env)
            self.assertEqual(self.guest.recv(9,socket.MSG_WAITALL),b'run\ndone\n')
            self.session.timeline.event.assert_called_once_with('sogo-draft-inventory',state=state)
        self.offer('sogo-sso',b'')
        with patch('shared_vm.install_site_trust'), self.assertRaises(CaseFailure):
            with self.session.handoff(0,'sogo-sso'):raise CaseFailure('client-exit','save')
        self.assertEqual(self.guest.recv(9,socket.MSG_WAITALL),b'run\nskip\n')

    def test_draft_readback_refuses_mismatch_and_unknown_flags(self):
        self.offer('sogo-sso', b'SOGO-DRAFT 22 single\n')
        with patch('shared_vm.install_site_trust'), self.assertRaises(CaseFailure) as failure:
            with self.session.handoff(0,'sogo-sso') as env: self.receipt(env)
        self.assertEqual(failure.exception.args, ('handoff-close', 'draft-uid-mismatch'))
        for step in ('draft-uid-mismatch', 'missing-guest-witness'):
            self.assertTrue(known_handoff_step(('sogo','web'),step,'handoff-close'))
            self.assertFalse(known_handoff_step(('sogo','web'),step))
        self.guest.sendall(b'FULL-CASE 1\n')
        self.session.advance(1,False)
        self.assertEqual(self.guest.recv(14,socket.MSG_WAITALL),b'run\ndone\nskip\n')
        from failure_steps import DRAFT_FAILURES
        for step in DRAFT_FAILURES:
            self.connect()
            self.offer('sogo-sso',f'SOGO-REFUSED {step}\n'.encode())
            with patch('shared_vm.install_site_trust'), self.assertRaises(CaseFailure) as refused:
                with self.session.handoff(0,'sogo-sso') as env:self.receipt(env)
            self.assertEqual(refused.exception.args,('handoff-close',step))
            self.assertTrue(known_handoff_step(('sogo','web'),step,'handoff-close'))
            self.assertFalse(known_handoff_step(('forgejo','web'),step,'handoff-close'))
        for line in (b'SOGO-REFUSED other\n',b'SOGO-DRAFT 21 private\n',b'SOGO-DRAFT 4294967296 single\n'):
            self.connect()
            self.offer('sogo-sso',line)
            with patch('shared_vm.install_site_trust'), self.assertRaisesRegex(RuntimeError,'draft'):
                with self.session.handoff(0,'sogo-sso') as env:
                    self.receipt(env)

    def test_draft_readback_requires_a_single_private_receipt(self):
        for problem in ('missing', 'linked', 'symlink', 'permissions', 'fifo', 'extra'):
            with self.subTest(problem=problem):
                self.connect()
                self.offer('sogo-sso', b'SOGO-DRAFT 21 single\n')
                with patch('shared_vm.install_site_trust'), self.assertRaisesRegex(CaseFailure, 'draft-uid-mismatch'):
                    with self.session.handoff(0,'sogo-sso') as env:
                        path = Path(env['PW_SITE'])/'draft.uid'
                        if problem == 'fifo': os.mkfifo(path, 0o600)
                        elif problem != 'missing':
                            self.receipt(env, b'21\n' if problem == 'extra' else b'21')
                            if problem == 'linked': (path.parent/'alias').hardlink_to(path)
                            if problem == 'symlink': path.symlink_to(path.rename(path.parent/'original'))
                            if problem == 'permissions': path.chmod(0o644)

    def test_no_success_event_before_complete_draft_readback(self):
        good = b'SOGO-DRAFT 21 single\n'
        for trailer, error in [(good*2, RuntimeError), (b'', CaseFailure),
                               (good+b'FAILED line 1\n', RuntimeError), (b'OTHER\n', RuntimeError)]:
            self.connect()
            self.session.timeline = Mock()
            self.offer('sogo-sso', trailer)
            with patch('shared_vm.install_site_trust'), self.assertRaises(error):
                with self.session.handoff(0,'sogo-sso') as env: self.receipt(env)
            self.session.timeline.event.assert_not_called()

    def test_workplace_never_requests_shared_draft_witness(self):
        self.offer('sogo-sso', b'')
        with patch.dict(os.environ, PW_DRAFT_WITNESS='1'), patch('shared_vm.install_site_trust'), \
                self.session.handoff(0, 'sogo-sso', workplace=True) as env:
            self.assertNotIn('PW_DRAFT_WITNESS',env)
        self.assertEqual(self.guest.recv(16),b'run\n')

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
                self.receipt(env,b'b'*32+b'\n','kopia-receipt-id')
        self.connect()  # The mismatched observation ended that exchange.
        self.offer('kopia-sso', b'KOPIA-VERIFIED '+b'a'*32+b' '+b'c'*64+b'\n')
        with patch('shared_vm.install_site_trust'), self.session.handoff(0,'kopia-sso') as env:
            self.receipt(env,b'a'*32+b'\n','kopia-receipt-id')
        self.assertEqual(list(self.private.iterdir()), [])
        trailer=b'KOPIA-VERIFIED '+b'a'*32+b' '+b'c'*64+b'\n'
        for invalid in (trailer+trailer,trailer+b'FAILED line 1\n',trailer[:-12]+b'\n'):
            self.connect();self.offer('kopia-sso',invalid)
            with patch('shared_vm.install_site_trust'),self.assertRaises(RuntimeError),self.session.handoff(0,'kopia-sso') as env:
                self.receipt(env,b'a'*32+b'\n','kopia-receipt-id')

    def test_public_crl_is_only_handed_to_matrix_and_call_suites(self):
        self.session.public_edge=10444;self.session.domain_port=10445
        self.session.domain_crl=self.private/'issuer-crl.json'
        for suite, witness, expect in [('element-sso',b'MAS-LINKED\n',True),('element',b'',True),('sogo-sso',b'SOGO-DRAFT 3 single\n',False)]:
            self.offer(suite,witness)
            with self.session.handoff(0,suite) as env:
                self.assertEqual(env['PW_REAL_DOMAIN'],'yes')
                self.assertEqual(env.get('PW_DOMAIN_CRL'),str(self.session.domain_crl) if expect else None)
                if suite=='sogo-sso': self.receipt(env,b'3')
            self.assertEqual(self.guest.recv(4,socket.MSG_WAITALL),b'run\n')
            if suite=='sogo-sso': self.assertEqual(self.guest.recv(5,socket.MSG_WAITALL),b'done\n')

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

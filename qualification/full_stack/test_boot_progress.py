"""Supervisor protocol tests: synthetic observations are not guest receipts."""
import json
from pathlib import Path
import socket
import tempfile
import unittest
import uuid
from unittest.mock import Mock

from boot_progress import Timeline, UNITS
from shared_vm import Session, observer


class BootProgressTest(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.clock = Mock(return_value=0.0)
        self.timeline = self.enterContext(Timeline(self.directory, 1, {'linux'}, self.clock))

    def rows(self):
        return [json.loads(l) for l in self.timeline.path.read_text().splitlines()]

    def test_repeated_heartbeat_does_not_reset_state_age(self):
        idx = UNITS.index('p0v3-vm-grafana.service')
        sample = bytearray(b'i' * len(UNITS)); sample[idx] = ord('h')
        self.timeline.snapshot(bytes(sample))
        self.clock.return_value = 20
        self.timeline.snapshot(bytes(sample))
        last = self.rows()[-1]
        self.assertEqual(last['unchanged_s'], 20)
        self.assertEqual(last['changes'], {})
        self.assertEqual(last['starting'], {'p0v3-vm-grafana.service': ['start-post',20]})
        self.clock.return_value = 30
        sample[idx] = ord('f'); self.timeline.snapshot(bytes(sample))
        self.assertEqual(self.rows()[-1]['changes'], {'p0v3-vm-grafana.service':'failed'})

    def test_silence_unavailable_and_bad_frames(self):
        self.clock.return_value=16; self.timeline.waiting()
        self.assertIsNone(self.rows()[-1]['last_guest_signal_s_ago'])
        self.timeline.snapshot(b'unavailable')
        self.clock.return_value=50; self.timeline.waiting()
        self.assertEqual(self.rows()[-1]['last_guest_signal_s_ago'],34)
        for bad in (b'i',b'?' * len(UNITS),b'private-example'):
            with self.assertRaisesRegex(RuntimeError,'invalid boot snapshot'): self.timeline.snapshot(bad)
        self.assertNotIn('private-example',self.timeline.path.read_text())
        self.assertEqual(self.timeline.path.stat().st_mode & 0o777,0o600)

    def test_heartbeat_alone_cannot_make_guest_ready(self):
        host,guest=socket.socketpair(); self.enterContext(host); self.enterContext(guest)
        guest.sendall(b'FULL-START\nFULL-BOOT '+b'a'*len(UNITS)+b'\nFULL-FAIL p0v3-vm-grafana.service\n')
        session=Session(host,self.directory,0,0,self.timeline)
        with self.assertRaisesRegex(RuntimeError,'guest not ready'): session.ready()
        self.assertFalse(hasattr(session,'site_id'))
        self.assertEqual([r['event'] for r in self.rows()],['observer-online','guest-sample','guest-failed'])

    def test_boot_only_has_no_client_handoff(self):
        path=self.directory/'observer'; observer(path,{})
        text=path.read_text(); self.assertNotIn('@FULL_BOOT_UNITS@',text)
        self.assertNotIn('/usr/libexec/p0/owner-access',text)
        self.assertTrue(text.endswith('exit 0\n'))

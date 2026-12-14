from contextlib import contextmanager, redirect_stdout
import io
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import shared_vm

ROOT = Path(__file__).resolve().parents[1]
METHOD = shared_vm.Session.terminal_transport
LAST = len(shared_vm.required_cases(True)) - 1


class TerminalProtocolTests(unittest.TestCase):
    def test_partial_bridge_bind_skips_pending_frame_and_closes_first_bridge(self):
        guest = SimpleNamespace(terminal=True, usable=True, terminal_open=False, advance=Mock(), qmp=None,
                                rtc=True, cid=301, web=17001, mail=17002)
        first_closed = []

        @contextmanager
        def host(cid, port):
            self.assertEqual(cid, guest.cid)
            if port == 29930:
                raise OSError('bridge refused')
            self.assertEqual(port, 4430)
            try:
                yield 18001
            finally:
                first_closed.append(True)

        with patch.dict(METHOD.__wrapped__.__globals__, remove_nics=Mock(), assert_closed=Mock(),
                        runpy=SimpleNamespace(run_path=lambda _: {'host': host})):
            with self.assertRaises(shared_vm.CaseFailure) as failure:
                with METHOD(guest):
                    self.fail('client started without both bridges')
            self.assertEqual(failure.exception.args, ('fixture-handoff','qbt-host-mail'))
            guest.advance.assert_called_once_with(LAST, False)
            self.assertTrue(guest.terminal_open)
            self.assertEqual((guest.web, guest.mail), (17001, 17002))
            self.assertEqual(first_closed, [True])

    def test_client_error_passes_to_case_handler_without_second_protocol_ack(self):
        guest = SimpleNamespace(terminal=True, usable=True, terminal_open=False, advance=Mock(), qmp=None,
                                rtc=True, cid=301, web=17001, mail=17002)
        closed = []

        @contextmanager
        def host(_, port):
            try:
                yield port + 15
            finally:
                closed.append(port)

        closed_old = Mock()
        with patch.dict(METHOD.__wrapped__.__globals__, remove_nics=Mock(), assert_closed=closed_old,
                        runpy=SimpleNamespace(run_path=lambda _: {'host': host})):
            with self.assertRaisesRegex(ValueError, '^client refused$'):
                with METHOD(guest):
                    self.assertEqual((guest.web, guest.mail), (4445, 29945))
                    raise ValueError('client refused')
            guest.advance.assert_not_called()
            closed_old.assert_called_once_with(17001,17002)
            self.assertEqual(closed, [29930,4430])

    def test_terminal_guest_reports_single_fixed_refusal(self):
        out = io.StringIO()
        source = ROOT/'journeys/qbittorrent/native-guest.py'
        with patch.object(sys, 'argv', [str(source), '/unused', 'sso', 'terminal']), \
                patch.object(Path, 'iterdir', side_effect=OSError('opaque fixture failure')), redirect_stdout(out):
            with self.assertRaises(SystemExit) as stopping:
                runpy.run_path(str(source), run_name='__main__')
        self.assertEqual(stopping.exception.code, 101)
        self.assertEqual(out.getvalue(), '')


if __name__ == '__main__':
    unittest.main()

"""Timeout recovery does not waive public authority or trust checks."""
import asyncio
from collections import Counter
from contextlib import redirect_stdout
import io
import socket
import ssl
import unittest
from unittest.mock import AsyncMock, Mock, patch

from domain_gateway import check_transport, measured_pipe


class RetryTest(unittest.TestCase):
    def test_one_timeout_then_full_verification(self):
        with patch('domain_gateway.verify_edge',side_effect=[TimeoutError(),None]) as call, patch('domain_gateway.time.sleep'), redirect_stdout(io.StringIO()):
            check_transport(10443,b'test fingerprint')
        self.assertEqual(call.call_count,2)
        self.assertEqual(call.call_args.args[0],10443)
        self.assertEqual(call.call_args.args[2],b'test fingerprint')
        self.assertEqual(call.call_args.args[1].verify_mode,ssl.CERT_REQUIRED)

    def test_timeouts_remain_fatal_after_bounded_attempts(self):
        with patch('domain_gateway.verify_edge',side_effect=TimeoutError) as call, patch('domain_gateway.time.sleep'), redirect_stdout(io.StringIO()):
            with self.assertRaises(TimeoutError):check_transport(10443,b'test fingerprint')
        self.assertEqual(call.call_count,3)

    def test_wrong_certificate_is_not_retried(self):
        with patch('domain_gateway.verify_edge',side_effect=ssl.SSLCertVerificationError) as call, patch('domain_gateway.time.sleep') as pause:
            with self.assertRaises(ssl.SSLCertVerificationError):check_transport(10443,b'test fingerprint')
        call.assert_called_once()
        pause.assert_not_called()


class RelayPipeTest(unittest.IsolatedAsyncioTestCase):
    async def test_dead_direction_closes_transport_instead_of_leaving_it_half_alive(self):
        for error in (TimeoutError(), BrokenPipeError()):
            with self.subTest(error=type(error).__name__):
                reader,writer = Mock(read=AsyncMock(side_effect=error)), Mock()
                counts=Counter()
                await measured_pipe(reader,writer,counts,'test')
                self.assertEqual(dict(counts),{'test-io-ended':1})
                writer.close.assert_called_once()
                writer.write.assert_not_called()

    async def test_peer_observes_eof_after_the_timeout(self):
        left,right=socket.socketpair()
        with left,right:
            _,writer=await asyncio.open_connection(sock=left)
            peer,other=await asyncio.open_connection(sock=right)
            try:
                await measured_pipe(Mock(read=AsyncMock(side_effect=TimeoutError)),writer,Counter(),'test')
                self.assertEqual(await asyncio.wait_for(peer.read(1),1),b'')
            finally:
                writer.close();other.close()
                await writer.wait_closed();await other.wait_closed()

    async def test_orderly_eof_preserves_the_other_direction(self):
        reader,writer = Mock(read=AsyncMock(return_value=b'')), Mock()
        counts=Counter()
        await measured_pipe(reader,writer,counts,'test')
        self.assertEqual(dict(counts),{'test-eof':1})
        writer.write_eof.assert_called_once()
        writer.close.assert_not_called()
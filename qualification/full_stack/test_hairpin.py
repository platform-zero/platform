"""Offline checks for the direct diagnostic; no listener, DNS writes or LAN required."""
import socket
import struct
import unittest
from unittest.mock import Mock, patch

from hairpin import Ingress, ROUTER, tcp_witness
from hairpin_lan import consume


def saved_syn():
    header=bytearray(52)
    header[0]=0x45
    header[9]=6
    struct.pack_into('!I',header,24,12345)
    header[32:34]=bytes([0x80,2])
    header[40:]=bytes([1,1,8,10])+struct.pack('!II',67890,0)
    return bytes(header)


class KernelAdmission(unittest.IsolatedAsyncioTestCase):
    def test_absent_or_partial_metadata_is_never_admitted(self):
        message=saved_syn()
        self.assertEqual(tcp_witness(message),(12345,67890))
        for size in range(len(message)):
            self.assertIsNone(tcp_witness(message[:size]))
        for i,value in ((0,0x65),(9,17),(32,0x20),(33,18),(42,0),(43,0),(43,255)):
            other=bytearray(message);other[i]=value
            self.assertIsNone(tcp_witness(other))

    async def test_rewriting_router_alone_cannot_reach_the_guest(self):
        conn=Mock();conn.getsockopt.return_value=saved_syn()
        writer=Mock()
        def peer(addr):
            writer.get_extra_info.side_effect={'peername':(addr,3222),'socket':conn}.__getitem__
        service=Ingress(None,None,None,None)
        with patch.object(service,'consume',side_effect=[True,False]) as match:
            peer('192.0.2.1')
            self.assertFalse(await service.admit(writer))
            match.assert_not_called()
            peer(ROUTER)
            self.assertTrue(await service.admit(writer))
            self.assertFalse(await service.admit(writer))
            match.assert_called_with((12345,67890))
            conn.getsockopt.assert_called_with(socket.IPPROTO_TCP,socket.TCP_SAVED_SYN,160)
            self.assertEqual(dict(service.counts),{'other-peer':1,'matched':1,'not-matched':1})

    def test_lease_is_one_use_and_no_unknown_metadata_reaches_kernel_control(self):
        with patch('hairpin_lan.sp.run') as command:
            for value in (-1,2**32):
                with self.assertRaises(RuntimeError):consume(0,value)
            command.assert_not_called()
            command.return_value.returncode=1
            self.assertFalse(consume(1,2))
            self.assertEqual(command.call_args.args[0][:6],['nft','delete','element','inet','p0_hairpin','pending'])

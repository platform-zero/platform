#!/usr/bin/python3
"""Grow-only policy boundaries; these do not substitute for a live VM proof."""
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from virtio_mem import GIB, GrowOnly, Trial


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.p = GrowOnly()

    def test_arguments_do_not_preallocate_the_growth_region(self):
        options = self.p.arguments()
        self.assertEqual(options[:2], ['-m','6144M,maxmem=12288M'])
        self.assertIn(f'size={6*GIB}',options[3])
        self.assertIn('requested-size=0,prealloc=off',options[5])

    def test_guest_low_watermark_is_strict(self):
        self.assertEqual(self.p.next(2*GIB,0,0,20*GIB),('healthy',None))
        self.assertEqual(self.p.next(2*GIB-1,0,0,20*GIB),('grow',2*GIB))

    def test_host_reserve_includes_entire_increment(self):
        self.assertEqual(self.p.next(GIB,0,0,10*GIB),('grow',2*GIB))
        self.assertEqual(self.p.next(GIB,0,0,10*GIB-1),('host-reserve',None))

    def test_pending_online_does_not_queue_another_request(self):
        self.assertEqual(self.p.next(GIB,0,2*GIB,20*GIB),('pending',None))
        self.assertEqual(self.p.next(GIB,2*GIB,2*GIB,20*GIB),('grow',4*GIB))
        with self.assertRaises(ValueError): self.p.next(GIB,3*GIB,2*GIB,20*GIB)

    def test_clamps_or_refuses_at_ceiling(self):
        p = GrowOnly(ceiling=11*GIB)
        self.assertEqual(p.next(GIB,4*GIB,4*GIB,9*GIB),('grow',5*GIB))
        self.assertEqual(p.next(GIB,5*GIB,5*GIB,20*GIB),('ceiling',None))
        self.assertEqual(p.next(3*GIB,5*GIB,5*GIB,20*GIB),('healthy',None))

    def test_refused_request_does_not_write_qmp(self):
        p = Trial()
        with patch.object(p, 'sizes',return_value=(0,0)), patch.object(p,'_qmp') as qmp, patch('virtio_mem.host_available',return_value=10*GIB-1):
            self.assertEqual(p.consider(GIB)[:2],('host-reserve',None))
            qmp.assert_not_called()

    def test_guest_channel_only_accepts_bounded_numeric_records(self):
        p = Trial()
        a,b = socket.socketpair()
        with a,b:
            p.attach(None,a)
            b.sendall(b'MEM sample 6123456 2097152 0 0 0\n')
            self.assertEqual(p.sample()['availableKiB'],2097152)
            self.assertEqual(b.recv(1),b'S')
            b.sendall(b'synthetic text must not be echoed\n')
            with self.assertRaisesRegex(RuntimeError,'^unrecognized guest memory record$'):
                p.sample()


if __name__ == '__main__':
    unittest.main()

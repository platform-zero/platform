#!/usr/bin/python3
"""Grow-only policy boundaries; these do not substitute for a live VM proof."""
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from virtio_mem import GIB, QOM, GrowOnly, Trial


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.p = GrowOnly()

    def test_arguments_do_not_preallocate_the_growth_region(self):
        options = self.p.arguments()
        self.assertEqual(options[:2], ['-m','6144M,maxmem=12288M'])
        self.assertIn(f'size={6*GIB}',options[3])
        self.assertIn('requested-size=0,prealloc=off',options[5])

    def test_guest_low_watermark_is_strict(self):
        self.assertEqual(self.p.next(2*GIB,0,0),('healthy',None))
        self.assertEqual(self.p.next(2*GIB-1,0,0),('grow',2*GIB))

    def test_guest_pressure_requests_one_increment(self):
        p = Trial()
        with patch.object(p,'sizes',return_value=(0,0)), patch.object(p,'_qmp') as qmp, patch.object(Path,'read_text') as read:
            self.assertEqual(p.consider(0),('grow',2*GIB))
            qmp.assert_called_once_with('qom-set',path=QOM,property='requested-size',value=2*GIB)
            read.assert_not_called()

    def test_pending_online_does_not_queue_another_request(self):
        self.assertEqual(self.p.next(GIB,0,2*GIB),('pending',None))
        self.assertEqual(self.p.next(GIB,2*GIB,2*GIB),('grow',4*GIB))
        with self.assertRaises(ValueError): self.p.next(GIB,3*GIB,2*GIB)

    def test_clamps_or_refuses_at_ceiling(self):
        p = GrowOnly(ceiling=11*GIB)
        self.assertEqual(p.next(GIB,4*GIB,4*GIB),('grow',5*GIB))
        self.assertEqual(p.next(GIB,5*GIB,5*GIB),('ceiling',None))
        self.assertEqual(p.next(3*GIB,5*GIB,5*GIB),('healthy',None))

    def test_refused_request_does_not_write_qmp(self):
        p = Trial()
        with patch.object(p,'sizes',return_value=(6*GIB,6*GIB)), patch.object(p,'_qmp') as qmp:
            self.assertEqual(p.consider(0),('ceiling',None))
            qmp.assert_not_called()

    def test_guest_channel_only_accepts_bounded_numeric_records(self):
        p = Trial()
        a,b = socket.socketpair()
        with a,b:
            p.attach(None,a)
            b.sendall(b'MEM sample 6123456 2097152 0 0 0\n')
            self.assertEqual(p.sample()['availableKiB'],2097152)
            self.assertEqual(b.recv(1),b'S')
            b.sendall(b'MEM sample 6123456 0 0 0 0\n')
            self.assertEqual(p.sample()['availableKiB'],0)
            b.sendall(b'MEM sample 0 0 0 0 0\n')
            with self.assertRaisesRegex(RuntimeError,'guest memory total'):
                p.sample()
            b.sendall(b'synthetic text must not be echoed\n')
            with self.assertRaisesRegex(RuntimeError,'^unrecognized guest memory record$'):
                p.sample()


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""Probe the relay's fixed SFU lookup without touching host networking."""
import importlib.util
import ipaddress
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'rtc_private_media', Path(__file__).resolve().parents[1] / 'guest/rtc-private-media.py')
rtc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rtc)


class AddressTest(unittest.TestCase):
    network = ipaddress.IPv4Network('172.31.251.0/30')

    def test_waits_for_the_exact_container_network(self):
        with patch.object(rtc.sp, 'check_output', side_effect=[
            subprocess.CalledProcessError(125, ['podman', 'inspect']), '\n', '10.89.1.7\n',
        ]) as inspect, patch.object(rtc.time, 'sleep') as sleep:
            self.assertEqual(rtc.sfu_address(self.network), ipaddress.IPv4Address('10.89.1.7'))
            self.assertEqual(sleep.call_count, 2)
        for call in inspect.call_args_list:
            argv, = call.args
            self.assertEqual(argv[-1], 'p0v3-vm-livekit')
            self.assertIn('"p0v3-vm-net-qualification-web"', argv[-2])
            self.assertEqual(call.kwargs['timeout'], 5)

    def test_nonempty_foreign_address_fails_closed(self):
        for address in ('203.0.113.4', '172.31.251.1', 'not-an-address'):
            with self.subTest(address=address), patch.object(rtc.sp, 'check_output', return_value=address) as inspect:
                with self.assertRaises(ValueError):
                    rtc.sfu_address(self.network)
                inspect.assert_called_once()

    def test_startup_wait_is_bounded(self):
        with patch.object(rtc.time, 'monotonic', side_effect=[0, 0, 46]), \
                patch.object(rtc.time, 'sleep'), patch.object(rtc.sp, 'check_output', return_value=''):
            with self.assertRaisesRegex(RuntimeError, 'did not become ready'):
                rtc.sfu_address(self.network)


if __name__ == '__main__':
    unittest.main()

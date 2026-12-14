"""Offline protocol and isolation checks; no site, browser, secrets or network."""
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('poc_web',Path(__file__).with_name('run.py'))
poc=importlib.util.module_from_spec(spec)
spec.loader.exec_module(poc)


class TestDriver(unittest.TestCase):
    def test_no_missing_or_reordered_pass(self):
        for bad in [b'',b'observed 1\n',b'prepared\n',b'observed 2',b'not-a-receipt\n']:
            with self.assertRaises(RuntimeError):
                poc.protocol(io.BytesIO(bad),'observed 2')
        poc.protocol(io.BytesIO(b'observed 2\n'),'observed 2')

    def test_only_fixed_diagnostic_labels(self):
        with self.assertRaisesRegex(RuntimeError,'failed-prepare create-chore timeout'):
            poc.protocol(io.BytesIO(b'failed-prepare create-chore timeout\n'),'prepared')
        for value in (b'failed-read private-value timeout\n',b'private-value\n',b'\xff'*100):
            with self.assertRaisesRegex(RuntimeError,'^worker protocol failure$'):
                poc.protocol(io.BytesIO(value),'prepared')

    def test_direct_isolate_has_no_default_route(self):
        dev={'ifname':'private0','linkinfo':{'info_kind':'dummy'},'flags':['LOWER_UP'],
             'addr_info':[{'family':'inet','local':'192.0.2.1','prefixlen':32}]}
        devices=[{'ifname':'lo'},dev]
        def inspect(rows,ipv4=b'',ipv6=b''):
            with patch.object(poc.sp,'check_output',side_effect=[json.dumps(rows),ipv4,ipv6]):
                poc.verify_direct_lan()
        inspect(devices)
        with self.assertRaises(ValueError):inspect(devices,b'default')
        with self.assertRaises(ValueError):inspect(devices,ipv6=b'default')
        with self.assertRaises(ValueError):inspect(devices+[{'ifname':'eth0'}])
        with self.assertRaises(ValueError):inspect([devices[0],dict(dev,linkinfo={'info_kind':'veth'})])


if __name__=='__main__':unittest.main()

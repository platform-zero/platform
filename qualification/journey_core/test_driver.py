"""Offline protocol and isolation checks; no site, browser, secrets or network."""
import importlib.util
import io
import json
import socket
import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('poc_web',Path(__file__).with_name('returning.py'))
poc=importlib.util.module_from_spec(spec)
spec.loader.exec_module(poc)


class TestDriver(unittest.TestCase):
    def test_no_missing_or_reordered_pass(self):
        for bad in [b'',b'observed 1\n',b'prepared\n',b'observed 2',b'not-a-receipt\n']:
            with self.assertRaises(RuntimeError):
                poc.protocol(io.BytesIO(bad),'observed 2')
        poc.protocol(io.BytesIO(b'observed 2\n'),'observed 2')
        with self.assertRaises(RuntimeError):poc.protocol(io.BytesIO(b'expired 2\n'),'observed 2')

    def test_only_fixed_diagnostic_labels(self):
        with self.assertRaisesRegex(RuntimeError,'failed-prepare create-chore timeout'):
            poc.protocol(io.BytesIO(b'failed-prepare create-chore timeout\n'),'prepared')
        for value in (b'failed-read private-value timeout\n',b'private-value\n',b'\xff'*100):
            with self.assertRaisesRegex(RuntimeError,'^worker protocol failure$'):
                poc.protocol(io.BytesIO(value),'prepared')

    def test_rejected_worker_sends_one_bounded_failure_and_exits_nonzero(self):
        # Invalid route: reject at planning, before making a browser or
        # reading an enrollment directory. No exception text on any channel.
        a,b=socket.socketpair()
        with a,b:
            a.settimeout(5)
            result=subprocess.run(['node',poc.HERE/'worker.cjs','not-a-profile','private-canary',str(b.fileno())],
                env={'PATH':'/usr/local/bin:/usr/bin:/bin'},pass_fds=(b.fileno(),),stdin=subprocess.DEVNULL,
                capture_output=True,timeout=10)
            b.close()
            with a.makefile('rb') as stream:
                raw=stream.read(97)
            self.assertEqual((result.returncode,result.stdout,result.stderr),(1,b'',b''))
            self.assertRegex(raw,rb'^failed-plan start (assertion|other)\n\Z')
            with self.assertRaisesRegex(RuntimeError,'^failed-plan start '):
                poc.protocol(io.BytesIO(raw),'prepared')

    def test_parent_rejects_failed_worker(self):
        # Exercise the actual parent/child pipe: no resource, credential or
        # browser can be opened under this deliberately invalid profile.
        with self.assertRaisesRegex(RuntimeError,r'^failed-plan start (assertion|other) \(waiting for prepared\)$'):
            with poc.worker('not-a-profile','donetick','donetick-sso',
                            {'PATH':'/usr/local/bin:/usr/bin:/bin'}):
                self.fail('unexpected reader grant')

    def test_reader_refuses_competing_slot_or_unidentified_vm_before_image_open(self):
        import disposable_vm as vm
        with tempfile.TemporaryDirectory() as tmp,patch.object(Path,'home',return_value=Path(tmp)),\
                patch.object(vm.sp,'run') as check:
            check.return_value.returncode=1
            with vm.vm_slot(timeout=0),self.assertRaises(BlockingIOError),vm.vm_slot(exclusive=True):
                self.fail('reader overlapped a local lease')
            check.assert_not_called()
            with vm.vm_slot(exclusive=True):
                with self.assertRaises(RuntimeError),vm.vm_slot(timeout=0):self.fail('second guest admitted')
            for rc in (0,2):
                check.return_value.returncode=rc
                with self.assertRaisesRegex(RuntimeError,'exclusive'),vm.vm_slot(exclusive=True):
                    self.fail('running VM or unknown process check accepted')
            with vm.vm_slot(timeout=0),vm.vm_slot(timeout=0):pass

    def test_direct_reader_checks_lease_and_descriptor_before_guest_or_disk(self):
        import disposable_vm as vm
        import fcntl,hashlib,os
        with tempfile.TemporaryDirectory() as tmp,patch.object(Path,'home',return_value=Path(tmp)),\
                patch.object(vm.sp,'run') as check:
            root=Path(tmp)/'image';data=b'issuer-free fixture';root.write_bytes(data);root.chmod(0o400)
            pin=hashlib.sha256(data).hexdigest()
            with vm._leased_image(root,pin) as fd:
                self.assertEqual(fcntl.fcntl(fd,fcntl.F_GETLEASE),fcntl.F_RDLCK)
                self.assertEqual(os.read(fd,64),data)
            with self.assertRaises(ValueError),vm.direct_image(root,pin):self.fail('caller authorized a managed leaf')
            with self.assertRaises(ValueError),vm.fixture(root,tmp,'donetick-stock',reader_pin=pin):pass
            check.return_value.returncode=0
            with patch.object(vm.hashlib,'file_digest') as digest,self.assertRaisesRegex(RuntimeError,'exclusive'),\
                    vm.fixture(root,tmp,'donetick-direct',reader_pin=pin):self.fail('opened while busy')
            digest.assert_not_called()
            check.return_value.returncode=1
            with self.assertRaises(ValueError),vm.fixture(root,tmp,'donetick-direct',reader_pin='0'*64):pass
            self.assertEqual([call.args[0] for call in check.call_args_list],[['pgrep','-x','qemu-system-x86']]*2)
            real=hashlib.file_digest
            def change(stream,kind):
                hashed=real(stream,kind);root.chmod(0o600);return hashed
            with patch.object(vm.hashlib,'file_digest',side_effect=change),self.assertRaises(ValueError),\
                    vm._leased_image(root,pin):self.fail('changed during hash')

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

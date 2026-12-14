"""Cold-boot telemetry and grow-only policy tests; no VM/qualification claims."""
import argparse
import base64
from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

# shared_vm installs the image test utilities on the import path.
import shared_vm
from elastic_memory import Controller, GIB, START, full_policy, guest_args
from run import validate_elastic


class MemoryTest(unittest.TestCase):
    def test_scoring_cli_uses_eight_gib_and_existing_transport(self):
        parser=argparse.ArgumentParser()
        defaults=dict(elastic_base_gib=8,media_actors=True,rtc=True,legacy_boot=False,
                      boot_only=False,targeted_diagnostic=False)
        validate_elastic(parser,argparse.Namespace(**defaults))
        for overrides in (dict(elastic_base_gib=10),dict(rtc=False),dict(media_actors=False),dict(legacy_boot=True)):
            with self.subTest(**overrides), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                validate_elastic(parser,argparse.Namespace(**(defaults|overrides)))
        validate_elastic(parser,argparse.Namespace(**(defaults|dict(elastic_base_gib=10,boot_only=True))))

    def test_full_profile_keeps_ceiling_and_reserve(self):
        p=full_policy(8)
        self.assertEqual((p.base,p.ceiling,p.reserve,p.low,p.step),tuple(n*GIB for n in (8,32,8,2,2)))
        admission=shared_vm.shutil._ntuple_diskusage(10**12,0,10**12)
        with patch('shared_vm.shutil.disk_usage',return_value=admission), patch('shared_vm.Path.read_text') as stat:
            stat.return_value=f'MemAvailable: {40959*1024} kB\n'
            with self.assertRaisesRegex(RuntimeError,'host cannot admit full site'):shared_vm.admit(Path('.'))
            stat.return_value=f'MemAvailable: {40960*1024} kB\n'
            shared_vm.admit(Path('.'))
        self.assertEqual(p.next(2*GIB-1,0,0,10*GIB-1),('host-reserve',None))
        self.assertEqual(p.next(2*GIB-1,0,0,10*GIB),('grow',2*GIB))
        self.assertRaises(ValueError,full_policy,5)

    def test_elastic_admission_checks_disk_but_does_not_read_host_memory(self):
        disk=shared_vm.shutil._ntuple_diskusage(10**12,0,10**12)
        with patch('shared_vm.shutil.disk_usage',return_value=disk) as stats, patch('shared_vm.Path.read_text') as mem:
            shared_vm.admit(Path('.'),elastic=True)
            stats.return_value=shared_vm.shutil._ntuple_diskusage(10**12,10**12,0)
            with self.assertRaisesRegex(RuntimeError,'elastic site .*disk'):shared_vm.admit(Path('.'),elastic=True)
            mem.assert_not_called()

    def test_guest_witness_starts_before_volume_prepare(self):
        values={}
        for arg in guest_args(19):
            if arg.startswith('type=11,value=io.systemd.credential.binary:'):
                key,value=arg.split(':',1)[1].split('=',1)
                values[key]=base64.b64decode(value)
        unit=values['systemd.extra-unit.p0-full-memory-agent.service']
        self.assertIn(b'Type=notify',unit)
        self.assertIn(b'Before=p0-site-prepare.service',unit)
        self.assertIn(b'Requires=p0-full-memory-agent.service',values['systemd.unit-dropin.p0-site-prepare.service'])
        self.assertIn(b"while wire.read(1)==b'S':",values['p0-full-memory-agent'])

    def test_pending_region_needs_both_guest_and_qmp_confirmation(self):
        with tempfile.TemporaryDirectory() as scratch:
            path=Path(scratch)/'mem.jsonl'
            host,guest=socket.socketpair()
            with host,guest:
                def packet(total,available):
                    return dict(action='sample',totalKiB=total,availableKiB=available,oomKills=0,swapUsedKiB=0,heldMiB=0)
                fails=[];boot=8*1024**2-8192;increase=2*1024**2
                controller=Controller(8,path,None,host,lambda:fails.append('failure'))
                guest.sendall(START)
                with patch.object(controller.trial,'sample',side_effect=[packet(boot,7*1024**2),packet(boot,2048),packet(boot,2500),packet(boot+increase,6*1024**2),packet(boot+increase,6*1024**2)]), patch.object(controller.trial,'sizes',side_effect=[(0,0),(2*GIB,2*GIB),(2*GIB,2*GIB)]), patch.object(controller.trial,'consider',return_value=('grow',2*GIB,22*GIB)) as decide:
                    controller.start()
                    try:
                        deadline=time.monotonic()+3
                        while time.monotonic()<deadline and (not path.exists() or '"event": "onlined"' not in path.read_text()):
                            time.sleep(.02)
                        self.assertIn('"event": "onlined"',path.read_text())
                        self.assertEqual(decide.call_count,1)
                    finally:controller.stop()
                controller.check_finished()
                self.assertEqual(fails,[])
                events=[json.loads(line)['event'] for line in path.read_text().splitlines()]
                self.assertEqual(events,['profile','initial','requested','onlined','window-low','controller-stopped'])

    def test_ready_is_not_complete_workload_evidence(self):
        with tempfile.TemporaryDirectory() as scratch:
            host,guest=socket.socketpair()
            with host,guest:
                ctl=Controller(8,Path(scratch)/'mem.jsonl',None,host,lambda:None)
                ctl.working.set()
                ctl.check()
                with self.assertRaisesRegex(RuntimeError,'missing completed workload memory evidence'):
                    ctl.check_finished()

    def test_bad_handshake_refuses_without_exposing_payload(self):
        with tempfile.TemporaryDirectory() as scratch:
            host,guest=socket.socketpair()
            notified=threading.Event()
            with host,guest:
                path=Path(scratch)/'mem.jsonl'
                controller=Controller(24,path,None,host,notified.set)
                guest.sendall(b'NOAUTH!')
                controller.start()
                try:
                    self.assertTrue(notified.wait(2))
                    with self.assertRaisesRegex(RuntimeError,'early guest handshake'):controller.check()
                finally:controller.stop()
                self.assertNotIn('NOAUTH',path.read_text())


if __name__=='__main__':unittest.main()

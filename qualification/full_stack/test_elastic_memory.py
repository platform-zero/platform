"""Cold-boot telemetry and grow-only policy tests; no VM/qualification claims."""
import argparse
import base64
from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import runpy
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

# shared_vm installs the image test utilities on the import path.
import shared_vm
from elastic_memory import Controller, GIB, START, full_policy, guest_args, profile, verify_telemetry
# shared_vm also puts seafile/run.py on the path. Resolve the local CLI
# explicitly even when this suite runs in isolation.
validate_elastic = runpy.run_path(str(Path(__file__).with_name('run.py')))['validate_elastic']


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

                twin=path.with_suffix('.copy')
                twin.write_bytes(path.read_bytes());twin.replace(path)
                with self.assertRaisesRegex(RuntimeError,'changed workload'):controller.check_finished()

    def test_replay_checks_each_sample_and_the_whole_growth_sequence(self):
        policy=full_policy(8)
        initial=8131088
        def line(event,at,**extra):
            return dict(event=event,elapsedSeconds=at,**extra)
        sample=dict(action='sample',totalKiB=initial,availableKiB=1900000,oomKills=0,swapUsedKiB=0,heldMiB=0)
        high=dict(sample,totalKiB=initial+2097152,availableKiB=3900000)
        rows=[line('profile',0,**profile(policy)),line('initial',3,**sample),
              line('requested',4,**sample,hostAvailableMiB=10240,addedMiB=2048),
              line('onlined',4.5,**high,addedMiB=2048,seconds=.5),
              line('window-low',18,**sample),line('window-low',23,**high),line('controller-stopped',23)]
        def encode(sequence):
            return b''.join((json.dumps(row,sort_keys=True)+'\n').encode() for row in sequence)
        data=encode(rows)
        verify_telemetry(data,policy,cut=False)
        verify_telemetry(encode(rows[:-1]+[line('controller-cut',23)]),policy,cut=True)
        for i,change in [(0,dict(baseMiB=10240)),(0,dict(hostReserveMiB=0)),(1,dict(event='window-low')),
                         (1,dict(totalKiB=7999000)),(1,dict(action='held')),(1,dict(oomKills=1)),
                         (2,dict(addedMiB=4096)),(2,dict(availableKiB=2097152)),(2,dict(hostAvailableMiB=10239)),
                         (3,dict(totalKiB=initial)),(3,dict(addedMiB=0)),(3,dict(seconds=1)),(3,dict(seconds=True)),
                         (4,dict(availableKiB=0)),(4,dict(heldMiB=1)),(4,dict(oomKills=False)),
                         (4,dict(swapUsedKiB=1)),(4,dict(elapsedSeconds=4)),(4,dict(extra=0)),
                         (5,dict(totalKiB=initial)),(5,dict(event='initial')),(6,dict(event='controller-cut')),
                         (6,dict(elapsedSeconds=float('nan'))),(6,dict(elapsedSeconds=float('inf')))]:
            with self.subTest(i=i,change=change),self.assertRaisesRegex(RuntimeError,'invalid workload'):
                verify_telemetry(encode(rows[:i]+[rows[i]|change]+rows[i+1:]),policy,cut=False)
        for bad in (data[:-1], data+b'\n',data+data, data.replace(b'"oomKills": 0',b'"oomKills": 1, "oomKills": 0'),
                    encode(rows[:2]+rows[3:]),encode(rows[:3]+[rows[2]]+rows[3:]),encode(rows[:3]+rows[4:]),
                    encode(rows[:4]+rows[-1:]),encode(rows[:2]+[line('window-low',34,**sample),line('controller-stopped',34)]),
                    encode(rows[:2]+[line('controller-failed',4)]+rows[2:])):
            with self.assertRaisesRegex(RuntimeError,'invalid workload'):verify_telemetry(bad,policy,cut=False)
        with self.assertRaises(RuntimeError):verify_telemetry(data,policy,cut=True)

    def test_long_synthetic_trace_is_not_standard_or_cut_evidence(self):
        policy=full_policy(8)
        def row(event,at,**extra):
            return (json.dumps(dict(event=event,elapsedSeconds=at,**extra),sort_keys=True)+'\n').encode()
        sample=dict(action='sample',totalKiB=8131088,availableKiB=3900000,oomKills=0,swapUsedKiB=0,heldMiB=0)
        start=row('profile',0,**profile(policy))+row('initial',3,**sample)
        end=row('controller-stopped',259200)
        trace=start+b''.join(row('window-low',n,**sample) for n in range(15,259201,15))+end
        verify_telemetry(trace,policy,cut=False,doctor_soak=True)
        with self.assertRaises(RuntimeError):verify_telemetry(trace,policy,cut=False)
        with self.assertRaises(RuntimeError):verify_telemetry(trace,policy,cut=True,doctor_soak=True)
        with self.assertRaises(RuntimeError):
            verify_telemetry(start+row('window-low',15,**sample)+end,policy,cut=False,doctor_soak=True)

    def test_reserve_and_ceiling_need_an_actual_low_memory_refusal(self):
        policy=full_policy(30)
        initial=30*1024**2-8192
        def evidence(host,available,decision='host-reserve'):
            sample=dict(action='sample',totalKiB=initial,availableKiB=available,oomKills=0,swapUsedKiB=0,heldMiB=0)
            rows=[('profile',profile(policy)),('initial',sample),(decision,dict(sample,hostAvailableMiB=host)),
                  ('window-low',sample),('controller-stopped',{})]
            return ''.join(json.dumps(dict(event=e,elapsedSeconds=i,**r),sort_keys=True)+'\n'
                           for i,(e,r) in enumerate(rows)).encode()
        verify_telemetry(evidence(10239,1900000),policy,cut=False)
        for bad in [evidence(10240,1900000),evidence(10239,900000),evidence(10239,2100000),evidence(10239,1900000,'ceiling')]:
            with self.assertRaises(RuntimeError):verify_telemetry(bad,policy,cut=False)

    def test_ready_is_not_complete_workload_evidence(self):
        with tempfile.TemporaryDirectory() as scratch:
            host,guest=socket.socketpair()
            with host,guest:
                ctl=Controller(8,Path(scratch)/'mem.jsonl',None,host,lambda:None)
                ctl.working.set()
                ctl.check()
                with self.assertRaisesRegex(RuntimeError,'missing completed workload memory evidence'):
                    ctl.check_finished()

    def test_initial_pressure_or_unsolicited_data_cannot_be_armed_for_a_cut(self):
        for data in (b'8130000 7000000 0 1 0\n', b'8130000 7000000 4 0 0\n',
                     b'8130000 7000000 0 0 0\nMEM'):
            with self.subTest(data=data),tempfile.TemporaryDirectory() as tmp:
                host,guest=socket.socketpair()
                with host,guest:
                    notify=threading.Event()
                    ctl=Controller(8,Path(tmp)/'mem.jsonl',None,host,notify.set)
                    guest.settimeout(3)
                    with patch.object(ctl.trial,'sizes',return_value=(0,0)):
                        ctl.start()
                        try:
                            guest.sendall(START)
                            self.assertEqual(guest.recv(1),b'S')
                            guest.sendall(b'MEM sample '+data)
                            self.assertTrue(notify.wait(3))
                            with self.assertRaisesRegex(RuntimeError,'initial telemetry'):ctl.expect_guest_loss()
                            self.assertFalse(ctl.cutting.is_set())
                        finally:ctl.stop()

    def test_deliberate_cut_accepts_only_disconnect_between_valid_samples(self):
        for arm, final, ok in ((True, b'', True), (False, b'', False), (True, b'MEM sample', False),
                               (True, b'MEM sample 8130000 7000000 0 0 0\nMEM', False),
                               (True, b'MEM sample 8130000 7000000 0 1 0\n', False),
                               (True, b'MEM sample 8130000 7000000 4 0 0\n', False)):
            with self.subTest(arm=arm,final=final),tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/'mem.jsonl'
                host,guest=socket.socketpair()
                with host,guest:
                    guest.settimeout(3)
                    notify=threading.Event()
                    ctl=Controller(8,path,None,host,notify.set)
                    with patch.object(ctl.trial,'sizes',return_value=(0,0)):
                        ctl.start()
                        try:
                            guest.sendall(START)
                            self.assertEqual(guest.recv(1),b'S')
                            guest.sendall(b'MEM sample 8130000 7000000 0 0 0\n')
                            self.assertEqual(guest.recv(1),b'S')  # sample in flight at loss
                            if arm:ctl.expect_guest_loss()
                            guest.sendall(final)
                            guest.shutdown(socket.SHUT_WR)
                            ctl.worker.join(3)
                        finally:ctl.stop()
                    if ok:
                        with self.assertRaisesRegex(RuntimeError,'changed workload'):ctl.check_finished()
                        ctl.check_finished(cut=True)
                        self.assertFalse(notify.is_set())
                        self.assertEqual(json.loads(path.read_text().splitlines()[-1])['event'],'controller-cut')
                    else:
                        with self.assertRaises(RuntimeError):ctl.check_finished()
                        if not arm:self.assertTrue(notify.is_set())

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

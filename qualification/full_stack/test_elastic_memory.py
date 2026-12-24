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
    def test_scoring_cli_validates_device_and_transport(self):
        parser=argparse.ArgumentParser()
        defaults=dict(elastic_base_gib=8,media_actors=True,rtc=True,legacy_boot=False)
        for base in (1,5,8,10,31):
            validate_elastic(parser,argparse.Namespace(**(defaults|dict(elastic_base_gib=base))))
        for overrides in (dict(elastic_base_gib=0),dict(elastic_base_gib=32),dict(rtc=False),dict(media_actors=False),dict(legacy_boot=True)):
            with self.subTest(**overrides), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                validate_elastic(parser,argparse.Namespace(**(defaults|overrides)))
        # The cumulative profile defaults to elastic sizing.
        from catalog import CUMULATIVE
        with (tempfile.TemporaryDirectory() as tmp, patch('shared_vm.vm_slot'),
              patch('shared_vm.os.access',return_value=True),
              patch('shared_vm.admit',side_effect=RuntimeError('admission boundary')) as admission):
            with self.assertRaisesRegex(RuntimeError,'admission boundary'):
                with shared_vm.fresh(None,1,Path(tmp),{},rtc=True,**CUMULATIVE):
                    self.fail('unexpected boot')
            admission.assert_called_once_with(Path(tmp),elastic=True)

    def test_full_profile_growth(self):
        p=full_policy(8)
        self.assertEqual((p.base,p.ceiling,p.low,p.step),tuple(n*GIB for n in (8,32,2,2)))
        self.assertEqual(p.next(2*GIB-1,0,0),('grow',2*GIB))
        self.assertEqual(full_policy(1).next(0,0,0),('grow',2*GIB))
        self.assertEqual(full_policy(31).next(0,0,0),('grow',GIB))
        for invalid in (False,1.5,-1,0,32,33):
            self.assertRaises(ValueError,full_policy,invalid)

    def test_elastic_scratch_space(self):
        disk=shared_vm.shutil._ntuple_diskusage(10**12,0,10**12)
        with patch('shared_vm.shutil.disk_usage',return_value=disk) as stats, patch('shared_vm.Path.read_text') as mem:
            shared_vm.admit(Path('.'),elastic=True)
            stats.return_value=shared_vm.shutil._ntuple_diskusage(10**12,10**12,0)
            with self.assertRaisesRegex(RuntimeError,'elastic site .*disk'):shared_vm.admit(Path('.'),elastic=True)
            mem.assert_not_called()

    def test_ca_hourly_requires_two_real_timer_intervals(self):
        runner=runpy.run_path(str(Path(__file__).resolve().parents[2]/'image/test-assurance-ovmf.py'))['run']
        identity,first,second='a'*64,'b'*64,'c'*64
        def observe(*args,**kwargs):
            inputs=kwargs['public_credentials']
            if args[3]=='assurance':
                self.assertEqual(inputs['p0-ca-timer-cut'],b'hourly-v1')
                self.assertEqual(kwargs['observer_args'],('journey','stage-timer'))
                line=f'P0_CA_BOOT_READ initial {identity} {first}'
            else:
                self.assertEqual(inputs,{'p0-ca-journey':b'returning-metrics','p0-ca-mode':b'sso'})
                self.assertEqual(kwargs['observer_args'],('journey','hourly',identity,first))
                self.assertEqual(args[4],'P0_CA_CADENCE returning ')
                line=f'P0_CA_CADENCE returning {identity} {second} {start} {end}'
            return kwargs['serial_project']('[ 1.00] p0-cold-observer[10]: '+line)
        with (tempfile.TemporaryDirectory() as tmp,patch('subprocess.run'),patch('shared_vm.admit'),
              patch('qbt_notice.saved',return_value=True),patch.object(Path,'read_bytes',return_value=b'policy'),
              patch.dict(runner.__globals__,digest=lambda _:'pin',boot=observe)):
            config=dict(journey='returning-metrics',scheduled=True,hourly=True)
            with self.assertRaisesRegex(RuntimeError,'hourly proof requires'):
                runner(None,'pin',Path(tmp),**config)
            for start,end in [(899999999,4500000000),(900000000,900000000),(900000000,4499999999),
                              (1260000001,4860000001),(900000000,4860000001)]:
                with self.assertRaisesRegex(RuntimeError,'unexpected timer cadence'):
                    runner(None,'pin',Path(tmp),reboot=True,**config)
            start,end=900000000,4500000000
            runner(None,'pin',Path(tmp),reboot=True,**config)

    def test_ca_launch_uses_controller_not_ceiling(self):
        runner = runpy.run_path(str(Path(__file__).resolve().parents[2]/'image/test-assurance-ovmf.py'))['run']
        def observe(*args, **kwargs):
            self.assertIsNone(kwargs['memory_mib'])
            self.assertNotIn('workplace_image',kwargs)
            self.assertNotIn('p0-ca-workplace',kwargs['public_credentials'])
            memory,peer,agent = kwargs['elastic']
            self.assertIsInstance(memory,Controller)
            self.assertEqual(memory.policy,full_policy(8))
            self.assertEqual(memory.policy.arguments()[1],'8192M,maxmem=32768M')
            self.assertIn('socket,id=fullmem,fd='+str(peer.fileno()),agent(peer.fileno()))
        with (tempfile.TemporaryDirectory() as tmp, patch('qbt_notice.saved',return_value=True),
              patch('shared_vm.admit') as admit, patch('subprocess.run'),
              patch.dict(runner.__globals__,digest=lambda _: 'pin',boot=observe)):
            scratch=Path(tmp)
            # Fake commissioning only; do not create any real disk or start QEMU.
            with patch.object(Path,'read_bytes',return_value=b'policy'):
                with self.assertRaisesRegex(RuntimeError,'missing integrated report'):
                    runner(None,'pin',scratch,journey='integrated')
                runner(None,'pin',scratch,browser=True)
            admit.assert_called_once_with(scratch,elastic=True)
            admit.reset_mock()
            workplace=scratch/'reviewed.qcow2'
            workplace.write_bytes(bytes(512))
            with self.assertRaisesRegex(RuntimeError,'sibling launcher'):
                runner(None,'pin',scratch,journey='workplace.lifecycle',mode='direct',disruptive=True,
                       workplace=workplace,workplace_pin='a'*64,static=True)
            admit.assert_not_called()

    def test_ca_reboot_requires_same_site_new_boot_and_no_recommission(self):
        runner = runpy.run_path(str(Path(__file__).resolve().parents[2]/'image/test-assurance-ovmf.py'))['run']
        with (tempfile.TemporaryDirectory() as tmp, patch('subprocess.run'),
              patch.object(Path,'read_bytes',return_value=b'policy')):
            for site,boot,before in [('a','b','e'),('c','d','e'),('a','d','f'),('a','d','e')]:
                calls=[]
                def observe(*args,**kwargs):
                    calls.append((args,kwargs))
                    phase, = kwargs['observer_args']
                    identity = ('a','b','e') if phase=='initial' else (site,boot,before)
                    line = 'P0_CA_BOOT_READ '+phase+' '+' '.join(x*64 for x in identity)
                    return kwargs['serial_project']('[ 1.00] p0-cold-observer[10]: '+line)
                with patch.dict(runner.__globals__,digest=lambda _: 'pin',boot=observe):
                    if before!='e':
                        with self.assertRaisesRegex(RuntimeError,'original CA history record'):
                            runner(None,'pin',Path(tmp),reboot=True)
                    elif (site,boot)==('a','d'):
                        runner(None,'pin',Path(tmp),reboot=True)
                    else:
                        with self.assertRaisesRegex(RuntimeError,'reboot did not preserve'):
                            runner(None,'pin',Path(tmp),reboot=True)
                first,second = calls
                self.assertEqual(first[0][2],second[0][2])
                self.assertEqual(first[1]['public_credentials'],{'p0-commission-v1':b'policy'})
                self.assertEqual(second[1]['public_credentials'],{})
                self.assertIsNot(first[1]['elastic'][0],second[1]['elastic'][0])
                self.assertEqual(second[1]['observer_args'],('returning',))
            with self.assertRaisesRegex(RuntimeError,'reboot requires'):
                runner(None,'pin',Path(tmp),reboot=True,journey='integrated')

    def test_ca_restore_boot_uses_independent_copy_only(self):
        runner = runpy.run_path(str(Path(__file__).resolve().parents[2]/'image/test-assurance-ovmf.py'))['run']
        import site_recovery_test_support as recovery
        boots=[]
        def observe(*args,**kwargs):
            phase,*rest = kwargs['observer_args']
            self.assertEqual(rest,[provider] if phase=='initial' else [provider,'a'*64])
            if phase=='returning':self.assertEqual(kwargs['import_credentials'],())
            boots.append((phase,args[2],kwargs['public_credentials']))
            return f'P0_CA_BOOT_READ {phase} site boot{len(boots)} '+('a'*64 if phase=='initial' else restored)+' '+'e'*64
        def copy(work,source,timeout,*,recovery,compress):
            self.assertEqual(compress,provider=='opensearch')
            self.assertEqual(source,boots[0][1])
            self.assertEqual(recovery[1],'binding')
            self.assertTrue(recovery[0].is_relative_to(store))
            return work/'restored.raw','cut','sha'
        with (tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as custody,
              patch('subprocess.run'), patch.object(Path,'read_bytes',return_value=b'policy'),
              patch.dict(runner.__globals__,digest=lambda _: 'pin',boot=observe),
              patch.object(recovery,'site_disk_uuid',return_value='uuid'),patch.object(recovery,'fsck') as fsck,
              patch.object(recovery,'provision_recovery',return_value='binding'),
              patch.object(recovery,'cold_copy',side_effect=copy),patch.object(recovery,'file_identity',return_value='cut') as identity):
            store=Path(custody).resolve()
            provider='restore'
            restored='a'*64
            runner(None,'pin',Path(tmp).resolve(),restore_store=store)
            self.assertEqual(boots[0][0],'initial')
            self.assertEqual(boots[1],('returning',boots[0][1].with_name('restored.raw'),{}))
            self.assertEqual([call.args[0] for call in fsck.call_args_list],[row[1] for row in boots])
            self.assertEqual(list(store.iterdir()),[])
            restored='b'*64
            boots.clear()
            with self.assertRaisesRegex(RuntimeError,'PostgreSQL records differ'):
                runner(None,'pin',Path(tmp).resolve(),restore_store=store)
            provider='mariadb'
            boots.clear()
            with self.assertRaisesRegex(RuntimeError,'MariaDB records differ'):
                runner(None,'pin',Path(tmp).resolve(),restore_store=store,mode='direct',
                       disruptive=True,journey='provider.mariadb')
            self.assertEqual(boots[0][2]['p0-ca-disruptive'],b'provider.mariadb')
            self.assertEqual(boots[1][2],{})
            provider='opensearch'
            boots.clear()
            with patch('shutil.which',return_value='/usr/bin/zstd'),patch('shutil.disk_usage') as disk, \
                 patch('qbt_notice.saved',return_value=True),patch('shared_vm.admit') as admit:
                scratch=Path(tmp).resolve()
                options=dict(restore_store=store,disruptive=True,journey='provider.opensearch')
                disk.return_value.free=497*1024**3
                with self.assertRaisesRegex(RuntimeError,'insufficient full cold-cut'):
                    runner(None,'pin',scratch,**options)
                with tempfile.TemporaryDirectory() as sibling:
                    with self.assertRaisesRegex(RuntimeError,'independent volume'):
                        runner(None,'pin',scratch,cold_scratch=Path(sibling).resolve(),**options)
                disk.return_value.free=498*1024**3
                with self.assertRaisesRegex(RuntimeError,'OpenSearch records differ'):
                    runner(None,'pin',scratch,**options)
                admit.assert_called_once_with(scratch,elastic=True)
                self.assertEqual(boots[0][2]['p0-ca-disruptive'],b'provider.opensearch')
            provider='restore'
            identity.return_value='changed'
            restored='a'*64
            boots.clear()
            with self.assertRaisesRegex(RuntimeError,'original changed'):
                runner(None,'pin',Path(tmp).resolve(),restore_store=store)
            self.assertEqual(list(store.iterdir()),[])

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
                with patch.object(controller.trial,'sample',side_effect=[packet(boot,7*1024**2),packet(boot,2048),packet(boot,2500),packet(boot+increase,6*1024**2),packet(boot+increase,6*1024**2)]), patch.object(controller.trial,'sizes',side_effect=[(0,0),(2*GIB,2*GIB),(2*GIB,2*GIB)]), patch.object(controller.trial,'consider',return_value=('grow',2*GIB)) as decide:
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
              line('requested',4,**sample,addedMiB=2048),
              line('onlined',4.5,**high,addedMiB=2048,seconds=.5),
              line('window-low',18,**sample),line('window-low',23,**high),line('controller-stopped',23)]
        def encode(sequence):
            return b''.join((json.dumps(row,sort_keys=True)+'\n').encode() for row in sequence)
        data=encode(rows)
        verify_telemetry(data,policy,cut=False)
        verify_telemetry(encode(rows[:-1]+[line('controller-cut',23)]),policy,cut=True)
        for i,change in [(0,dict(baseMiB=10240)),(0,dict(stepMiB=0)),(1,dict(event='window-low')),
                         (1,dict(totalKiB=7999000)),(1,dict(action='held')),(1,dict(oomKills=1)),
                         (2,dict(addedMiB=4096)),(2,dict(availableKiB=2097152)),(2,dict(extra=1)),
                         (3,dict(totalKiB=initial)),(3,dict(addedMiB=0)),(3,dict(seconds=1)),(3,dict(seconds=True)),
                         (4,dict(availableKiB=-1)),(4,dict(heldMiB=1)),(4,dict(oomKills=False)),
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

    def test_ceiling_requires_confirmed_growth(self):
        policy=full_policy(30)
        initial=dict(action='sample',totalKiB=30*1024**2-8192,availableKiB=0,oomKills=0,swapUsedKiB=0,heldMiB=0)
        expanded=dict(initial,totalKiB=initial['totalKiB']+2*1024**2)
        def evidence(sample, *, grow=True):
            rows=[('profile',profile(policy)),('initial',initial)]
            if grow:
                rows.extend([('requested',dict(initial,addedMiB=2048)),
                             ('onlined',dict(expanded,addedMiB=2048,seconds=1))])
            rows.extend([('ceiling',sample),('window-low',sample),('controller-stopped',{})])
            return ''.join(json.dumps(dict(event=e,elapsedSeconds=i,**r),sort_keys=True)+'\n'
                           for i,(e,r) in enumerate(rows)).encode()
        verify_telemetry(evidence(expanded),policy,cut=False)
        for bad in (evidence(initial,grow=False),evidence(dict(expanded,availableKiB=2100000)),
                    evidence(dict(expanded,oomKills=1)),evidence(dict(expanded,swapUsedKiB=1))):
            with self.assertRaises(RuntimeError):verify_telemetry(bad,policy,cut=False)

    def test_normal_stop_drains_one_outstanding_sample_and_reports_torn_reply(self):
        for torn in (False,True):
            with self.subTest(torn=torn),tempfile.TemporaryDirectory() as tmp:
                host,guest=socket.socketpair()
                with host,guest:
                    guest.settimeout(5)
                    notices=[]
                    ctl=Controller(8,Path(tmp)/'memory',None,host,lambda:notices.append('abort'))
                    packet=b'MEM sample 8130000 7000000 0 0 0\n'
                    with patch.object(ctl.trial,'sizes',return_value=(0,0)):
                        ctl.start()
                        try:
                            guest.sendall(START)
                            self.assertEqual(guest.recv(1),b'S')
                            guest.sendall(packet)
                            self.assertEqual(guest.recv(1),b'S')
                            guest.sendall(packet[:4])
                            stopper=threading.Thread(target=ctl.stop)
                            stopper.start()
                            self.assertTrue(ctl.done.wait(2))
                            if torn:guest.shutdown(socket.SHUT_WR)
                            else:
                                # Longer than the former forced close; still
                                # well inside the sample's own deadline.
                                time.sleep(3.25)
                                guest.sendall(packet[4:])
                            stopper.join(5)
                            self.assertFalse(stopper.is_alive())
                        finally:
                            guest.close()
                            ctl.stop()
                    self.assertEqual(notices,[])
                    if torn:
                        with self.assertRaisesRegex(RuntimeError,'guest sample'):ctl.check_finished()
                    else:ctl.check_finished()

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

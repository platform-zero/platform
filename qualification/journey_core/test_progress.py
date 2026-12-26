import gzip
import os
import re
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parents[1]/'image')]
import flight
import flight_guest
import flight_database
import assurance_coverage
import ovmf_test
import progress
import provider_guard


class ProgressTests(unittest.TestCase):
    def test_edge_partial_input_and_lost_ack_cannot_renew_or_replay(self):
        from unittest.mock import Mock
        import assurance_campaign as campaign
        from leaf_link import exchange
        link=Mock();log=[];clock=[0]
        watch=ovmf_test.ActivityGuard(lambda x:x,False,lambda *v:log.append(v));watch.start(0)
        peer=campaign.EdgeChannel(link,watch)
        with patch.object(campaign.time,'monotonic',side_effect=lambda:clock[0]):
            clock[0]=598;link.recv.return_value=b'D';peer.recv(1)
            self.assertEqual(watch.until,600);link.settimeout.assert_called_once_with(2)
            clock[0]=599;link.recv.side_effect=[bytes([i]) for i in b'DOMAIN1\n']
            exchange(peer,b'DOMAIN1');peer.verified(1);self.assertEqual(watch.until,1199)
            link.sendall.side_effect=OSError
            with self.assertRaises(OSError):peer.sendall(b'fixture')
            with self.assertRaises(RuntimeError):peer.sendall(b'fixture')
            link.sendall.assert_called_once();self.assertEqual(watch.until,1199)
            clock[0]=1199
            with self.assertRaises(TimeoutError):peer.recv(1)
            with self.assertRaises(TimeoutError):peer.verified(3)
        self.assertEqual(log[-1],(5,assurance_coverage.case_key('edge-domain')))
        from leaf_link import provision
        import socket,time
        log.clear()
        host,guest=socket.socketpair()
        with host,guest:
            def deliver(guard):
                channel=campaign.EdgeChannel(host,guard)
                exchange(channel,b'DOMAIN1');channel.verified(1)
                provision(channel,b'fixture',b'test');channel.verified(3)
            guest.sendall(b'DOMAIN1\nLOADED\n')
            projection=campaign.Observation('edge','abc',lambda x:x,deliver)
            watch=ovmf_test.ActivityGuard(projection,False,lambda *v:log.append(v))
            watch.start(time.monotonic())
            for marker in ('reserved','start'):
                watch('[ 1.0] p0-cold-observer[2]: P0_COORD '+marker+' abc edge')
            self.assertEqual(guest.recv(32)[8:],b'fixturetest')
            self.assertEqual(log[1:],[(5,assurance_coverage.case_key(k)) for k in ('P0_COORD','edge-domain','edge-loaded')])
            with self.assertRaises(RuntimeError):watch('[ 1.0] p0-cold-observer[2]: P0_COORD start abc edge')

    def test_media_digest_only_new_hashed_bytes_renew(self):
        import hashlib
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as tmp:
            disk=Path(tmp)/'disk'
            for size in (0,5,(32<<20)+1):
                with disk.open('wb') as out:out.truncate(size)
                with disk.open('rb') as f:expected=hashlib.file_digest(f,'sha256').hexdigest()
                self.assertEqual(ovmf_test.digest(disk),expected)
        proc=Mock();proc.wait.return_value=0
        end=b'done 33554432 '+b'f'*64+b'\n'
        def scan(chunks,times):
            with patch.object(ovmf_test.os,'read',side_effect=chunks),patch.object(ovmf_test.select,'select',return_value=([1],[],[])),patch.object(ovmf_test.time,'monotonic',side_effect=times):
                return ovmf_test._scan(proc)
        self.assertEqual(scan([b'16777216\n',b'33554432\n',end,b''],[0,0,599,599,1198,1198,1199,1199,1200,1200,1200]),'f'*64)
        with self.assertRaises(TimeoutError):scan([b'16777216\n'],[0,0,600])
        for row in (b'16777216\n16777216\n',b'33554432\n',end,b'0\n'):
            with self.assertRaises(RuntimeError):scan([row],[0,0,1])

    def test_sender_seal_counts_attempts_not_only_deliveries(self):
        import socket
        with tempfile.TemporaryDirectory() as tmp,patch.object(progress,'FLIGHT',tmp+'/local'):
            sender=progress.Sender()
            # No receiver for the opener or first event. The tail must
            # report both losses even if later datagrams arrive intact.
            sender.publish(17,3,1,0,0,0)
            with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
                sock.bind(progress.FLIGHT);sock.settimeout(2)
                sender.publish(17,3,2,0,0,0);sender.close();sender.close()
                first,last=(json.loads(sock.recv(512)) for _ in range(2))
                self.assertEqual(first[1],3)
                self.assertEqual(last[1],4)
                self.assertEqual(last[3:],[18,first[0],1,2,2,0])

    def test_stale_replay_and_late_proof_cannot_extend(self):
        w=progress.Watch(0)
        self.assertEqual(w.until,600)
        self.assertTrue(w.verify('browser','issuer-login',599))
        for path,step in [('browser','issuer-login'),('browser','launched'),('poll','activity'),('phone','unknown')]:
            self.assertFalse(w.verify(path,step,1100))
        self.assertEqual(w.until,1199)
        self.assertFalse(w.verify('browser','issuer-rotate',1199))
        self.assertTrue(progress.Watch(0).verify('emulator','boot',500))

    def test_independent_actors_in_one_invocation(self):
        w=progress.Watch(0)
        self.assertTrue(w.transition('phone','begin',0,1))
        self.assertTrue(w.transition('browser','begin',10,2))
        self.assertFalse(w.transition('phone','content',400,2))
        self.assertTrue(w.transition('browser','authenticated',599,2))
        self.assertEqual(w.until,600)
        self.assertFalse(w.transition('phone','end',600,1))
        self.assertFalse(w.transition('browser','witness',600,2))
        w=progress.Watch(0)
        self.assertTrue(w.transition('browser','begin',100,2))
        self.assertTrue(w.transition('browser','end',599,2))
        self.assertFalse(w.transition('browser','begin',599,2))
        self.assertEqual(w.until,600)

    def test_long_and_concurrent_operations(self):
        active=progress.Watch(0);blocked=progress.Watch(0)
        self.assertTrue(active.verify('emulator','adb',400))
        self.assertGreater(active.until,720)
        self.assertTrue(active.verify('emulator','boot',950))
        self.assertTrue(active.verify('emulator','packages',1500))
        self.assertGreater(active.until,1800)
        self.assertEqual(blocked.until,600)
        self.assertFalse(blocked.verify('phone','content',600))
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,P0_CA_SUPERVISED='1'),patch.object(progress,'CHANNEL',Path(tmp)):
            with self.assertRaises(OSError):progress.bound(25)
            os.mkfifo(Path(tmp)/'proof');(Path(tmp)/'events').touch()
            with self.assertRaises(RuntimeError):progress.horizon(25)

    def test_import_postconditions_bridge_long_graph_activation(self):
        guard=ovmf_test.ActivityGuard(lambda _:None,True);guard.start(0)
        for i in range(1,11):
            with patch.object(ovmf_test.time,'monotonic',return_value=i*270):
                guard(f'P0_ACTIVITY imported {i}')
        self.assertEqual(guard.until,3300)
        with patch.object(ovmf_test.time,'monotonic',return_value=3000):
            for count in ('10','9','0','9999','x'):
                self.assertIsNone(guard('P0_ACTIVITY imported '+count))
            self.assertEqual(guard.until,3300)
            guard('P0_ACTIVITY active p0-site-prepare.service')
        with patch.object(ovmf_test.time,'monotonic',return_value=3200):
            self.assertIsNone(guard('P0_ACTIVITY imported 11'))
            self.assertEqual(guard.until,3600)

    def test_host_budget_advances_only_once(self):
        for uart in (False,True):
            prefix='' if uart else '[ 21.10] p0-cold-observer[11]: '
            guard=ovmf_test.ActivityGuard(lambda _:None,uart)
            self.assertEqual(guard.start(0),600)
            def feed(at,msg):
                with patch.object(ovmf_test.time,'monotonic',return_value=at):guard(prefix+msg)
            feed(500,'P0_ACTIVITY active p0-site-prepare.service');self.assertEqual(guard.until,1100)
            feed(600,'P0_ACTIVITY active unknown.service');feed(700,'P0_ACTIVITY active p0-site-prepare.service')
            feed(800,'P0_CA_WAIT p0-appliance activating');self.assertEqual(guard.until,1100)
            feed(1099,'P0_ACTIVITY proof 123 1 2');self.assertEqual(guard.until,1699)
            for frame in ('123 1 2','123 1 0','122 0 1','123 2 6','123 1 10','123 1 3 text'):
                feed(1400,'P0_ACTIVITY proof '+frame)
            feed(1699,'P0_ACTIVITY proof 123 1 3');self.assertEqual(guard.until,1699)

    def test_peer_proof_contract(self):
        host=ovmf_test.ActivityGuard(lambda _:None,True)
        host.start(0)
        with patch.object(ovmf_test.time,'monotonic',return_value=500):
            for path,steps in enumerate(progress.STEPS.values()):
                for step in range(len(steps)):
                    frame=f'P0_ACTIVITY proof 1 {path} {step}'
                    self.assertEqual(host(frame),frame)
                    self.assertIsNone(host(frame))
                self.assertIsNone(host(f'P0_ACTIVITY proof 1 {path} {len(steps)}'))
            self.assertIsNotNone(host('P0_ACTIVITY proof 2 4 0'))
            self.assertIsNone(host('P0_ACTIVITY proof 1 4 1'))

    def test_cold_stream_blocks_never_replace_cut_or_repeat(self):
        import site_recovery_test_support as cold
        from unittest.mock import Mock
        proc=Mock();proc.wait.return_value=0
        def run(data):
            r,w=os.pipe();seen=[]
            with os.fdopen(r,'rb') as pipe:
                os.write(w,data);os.close(w)
                cold.wait_cold(proc,pipe.fileno(),seen.append)
            return seen
        frame=b'\x03\x00\x00\x00\x01'
        self.assertEqual(run(frame+b'\x01'+frame+b'\x02'),[(1<<32)+1,1,(2<<32)+1,2])
        for bad in (frame+frame+b'\x01\x02',frame,b'\x01'+frame[:3],b'\x01\x02'+frame):
            with self.assertRaises(RuntimeError):run(bad)
        replay=assurance_coverage.BootWatch('peer')
        replay.observe([1,1,0,1,0,0],1)
        replay.observe([2,2,6,(1<<32)+1,0,2],2)
        with self.assertRaises(ValueError):replay.observe([3,3,6,(1<<32)+1,0,3],3)

    def test_host_interboot_boundaries(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            with flight.campaign_capture(root,'test') as emit:
                for n in range(4):
                    emit(n,0)
                    if n in (1,2):
                        for step in range(4,11):
                            if step in (4,5,7,8,10):emit(n,((step-3)<<32)+4)
                            emit(n,step)
                    emit(n,1);emit(n,3)
            self.assertTrue(assurance_coverage.host_timeline(root,'test'))
            self.assertFalse(assurance_coverage.host_timeline(root,'foreign'))
            path=root/'host.flight.jsonl.gz';path.write_bytes(path.read_bytes()[:-8])
            self.assertFalse(assurance_coverage.host_timeline(root,'test'))

    def test_host_recovery_progress(self):
        from queue import SimpleQueue
        def project(row):return row
        project.cold_proofs=SimpleQueue()
        host=ovmf_test.ActivityGuard(project,True);host.start(0)
        with patch.object(ovmf_test.time,'monotonic',return_value=1):host('P0-RESTORE parked')
        with patch.object(ovmf_test.time,'monotonic',return_value=600):
            project.cold_proofs.put((1,599));host.poll_cold()
            self.assertEqual(host.until,1199)
            project.cold_proofs.put((1,600))
            with self.assertRaises(RuntimeError):host.poll_cold()

    def test_provider_monitor_and_unattached_fallback(self):
        host=ovmf_test.ActivityGuard(lambda _:None,False);host.start(0)
        def feed(index,step):
            return host(f'[    1.010] p0-cold-observer[10]: P0_ACTIVITY provider {index} {step}')
        with patch.object(ovmf_test.time,'monotonic',return_value=599):
            self.assertIsNone(feed(1,2));self.assertIsNotNone(feed(1,1))
            self.assertEqual(host.until,1199);self.assertIsNone(feed(1,1))
            self.assertIsNone(feed(0,2));self.assertIsNone(feed(8,1))
        with patch.object(ovmf_test.time,'monotonic',return_value=1199):
            self.assertIsNone(feed(1,2));self.assertEqual(host.until,1199)
        with tempfile.TemporaryDirectory() as tmp,patch.object(provider_guard,'PIPE',Path(tmp)/'pipe'):
            os.mkfifo(provider_guard.PIPE,0o600)
            with patch.dict(os.environ,P0_PROVIDER_WATCH='0'):
                self.assertEqual(provider_guard.bound(15),15)
            with patch.dict(os.environ,P0_PROVIDER_WATCH='1'):
                with self.assertRaises(OSError):provider_guard.bound(15)
        for index,count in enumerate(provider_guard.STAGES):
            self.assertEqual(flight.decode(json.dumps([1,2,17,index,count,0,0,0,2]).encode())[4],count)
            with self.assertRaises(ValueError):flight.decode(json.dumps([1,2,17,index,count+1,0,0,0,2]).encode())

    def test_database_window_tracks_real_session_not_manager_latency(self):
        from unittest.mock import Mock
        db=flight_database
        for engine,cls in ((1,'ReadOnlyPostgres'),(2,'LocalMaria')):
            for fault in (None,'disconnect','admission'):
                rows=[];stop=Mock();stop.is_set.side_effect=[False]*6+[True]
                session=Mock();values=[[1,2,3,4]] if engine==1 else [[4,2,3,4]]
                samples=[values]*6
                if fault=='disconnect':samples[2]=BrokenPipeError()
                session.sample.side_effect=samples
                manager=[Mock(returncode=0)]
                if fault=='admission':manager.insert(0,subprocess.TimeoutExpired('probe',5))
                if fault=='disconnect':manager.append(Mock(returncode=0))
                with (patch.object(db,cls,return_value=session),patch.object(db,'event',lambda *r:rows.append(r)),
                      patch.object(db.sp,'run',side_effect=manager) as gate,patch.object(db,'finish')):
                    db.observe(stop,engine,'fixture',[],b'',[])
                self.assertEqual(gate.call_count,len(manager))
                self.assertEqual([r[3] for r in rows if r[0]==13],{'disconnect':[3],'admission':[5],None:[]}[fault])
                self.assertEqual(rows[-1],(12,engine,3,6-int(bool(fault)),0,0))
                self.assertEqual(sum(r[0]==11 for r in rows),6-int(bool(fault)))
                self.assertEqual(session.close.call_count,1+int(fault=='disconnect'))
                self.assertEqual(sum(r[:3]==(12,engine,1) for r in rows),1+int(fault=='disconnect'))

    def test_counter_pipe_cannot_accept_wrong_payload_or_partial_reply(self):
        import io,runpy,contextlib
        native=flight_database.LocalMaria
        self.assertEqual(native.command_args[0],'p0v3-vm-mariadb')
        for option in ('--protocol=socket','--socket=/tmp/mysql.sock','-u health','--skip-reconnect'):
            self.assertIn(option,native.command_args[-1])
        self.assertNotIn('GLOBAL_STATUS',native.command_args[-1])
        self.assertTrue(native.request.startswith(b'START TRANSACTION READ ONLY;'))
        self.assertTrue(native.request.endswith(b"ROLLBACK;\nSELECT 'END';\n"))
        with self.assertRaises(ValueError):flight_database.counters(b'4 1 NULL 3\n5 1 2 3\n',native.expected)
        from unittest.mock import MagicMock
        ledger=MagicMock();db=ledger.connect.return_value;cur=db.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value=('Ssl_cipher','verified')
        cur.fetchall.return_value=[(name,1) for name in ('Com_insert','Com_select','Com_delete','Com_update','Innodb_row_lock_waits','Innodb_row_lock_time')]
        out=io.StringIO()
        with patch.object(runpy,'run_path',return_value={'CallbackLedger':lambda:ledger}),contextlib.redirect_stdout(out):
            exec(flight_database.MARIA,{'poll':io.BytesIO(b'1\n1\n')})
            ledger.connect.assert_called_once();db.close.assert_called_once()
            self.assertEqual(db.rollback.call_count,2)
            self.assertEqual(out.getvalue(),('4 1 1 1\n5 1 1 1\nEND\n')*2)
            cur.fetchone.return_value=('Ssl_cipher','')
            with self.assertRaises(RuntimeError):exec(flight_database.MARIA,{'poll':io.BytesIO(b'1\n')})
            self.assertEqual(db.rollback.call_count,3);self.assertEqual(db.close.call_count,2)
            self.assertEqual(out.getvalue().count('END'),2)
        with patch.object(flight_database,'event') as event:
            reader=flight_database.ReadOnlyMaria([sys.executable,'-IB'])
            self.assertNotIn('SHOW GLOBAL',str(reader.command))
            reader.header=b'x'*len(reader.header)
            flight_database.collect(2,[],b'',[],reader)
            self.assertIsNone(reader.proc)
            self.assertEqual(event.call_args_list[0].args[:3],(13,10,2))
            reader=flight_database.ReadOnlyPostgres([sys.executable,'-IB','-c',
                'import sys;sys.stdin.readline();print("1 2 3 4")'])
            flight_database.collect(1,[],b'',[],reader)
            self.assertIsNone(reader.proc)
            self.assertEqual(event.call_args.args[:3],(13,10,1))
            self.assertTrue(all(c.args[0]==13 for c in event.call_args_list))

    def test_restricted_rss_and_db_projection(self):
        self.assertEqual(flight_guest.rss_record(b'P0_RSS 3 47 1'),(15,3,47,1))
        self.assertEqual(flight_guest.bridge_record(b'mastodon-bridge-refusal-policy'),(19,4))
        self.assertEqual(flight_guest.bridge_record(b'mastodon-bridge-policy-script'),(19,6))
        for invalid in (b'mastodon-bridge-policy-other detail',b'mastodon-bridge-policy-hello',b'\xff'):
            with self.assertRaises(ValueError):flight_guest.bridge_record(invalid)
        for row in (b'P0_RSS 2 1 0', b'P0_RSS 4 0 0', b'P0_RSS 3 48 0',b'P0_RSS 3 1 18',b'P0_RSS 3 1 2 secret'):
            with self.assertRaises(ValueError):flight_guest.rss_record(row)
        with self.assertRaises(ValueError):flight.decode(b'[1,2,15,3,0,99]')
        self.assertEqual(flight_database.counters(b'1 40 10 0\n',[1]),[[1,40,10,0]])
        for bad in (b'1 40 2 secret',b'1 -1 0 0',b'1 0 0 0\n2 1 1 1',b''):
            with self.assertRaises(ValueError):flight_database.counters(bad,[1])

    def test_missing_stream_and_corrupt_archive_never_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);nonce='d'*64
            self.assertTrue(assurance_coverage.inspect(root,'peer',nonce)['gaps'])
            with flight.capture(root,'peer',nonce) as peer:
                peer.sendall(b'[1,11,1]\n[2,12,2]\n')
            (root/'peer.shutdown').write_text(json.dumps(dict(phase='peer',terminal='done',nonce=nonce)))
            self.assertTrue(assurance_coverage.inspect(root,'peer','e'*64)['gaps'])
            archive=root/'peer.flight.jsonl.gz';archive.write_bytes(archive.read_bytes()[:-5])
            self.assertTrue(assurance_coverage.inspect(root,'peer',nonce)['gaps'])

    def test_readiness_pair_loss_even_with_balanced_probes(self):
        import socket
        source=(HERE.parents[1]/'image/guest/guest-ready.sh').read_text()
        trace=source[source.index('trace_ordinal=0'):source.index('\nSECONDS=0')]
        with tempfile.TemporaryDirectory() as tmp,socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as receiver:
            receiver.bind(str(Path(tmp)/'record'));receiver.settimeout(2)
            script='set -eu\nunit=p0v3-vm-sample\n'+trace.replace('/run/p0-flight.sock','./record')
            subprocess.run(['bash','-c',script+'\ntrace 1 0;trace 2 1;trace 1 0;trace 2 0'],cwd=tmp,check=True)
            rows=[json.loads(receiver.recv(256)) for _ in range(4)]
        self.assertEqual([r[-1] for r in rows],[1,2,3,4])
        seq=assurance_coverage.ReadinessSequence()
        for row in rows:
            _,count,_,kind,unit,action,rc,_,ordinal=row
            self.assertEqual((count,kind),(1,14));seq.observe(unit,action,rc,ordinal)
        self.assertFalse(seq.next)
        with self.assertRaises(ValueError):seq.observe(unit,1,0,3)
        seq.observe(unit,1,0,1);seq.observe(unit,2,1,2)
        with self.assertRaises(ValueError):seq.observe(unit,1,0,5)
        with self.assertRaises(ValueError):seq.observe(unit,1,0,1)
        seq.observe(unit+1,1,0,1);seq.observe(unit+1,3,0,2)
        seq.observe(unit,1,0,3);seq.observe(unit,2,0,4)
        self.assertFalse(seq.next)

    def test_recordings_bound_to_boot_and_candidate(self):
        import hashlib
        release=dict(volume='a'*64,receipt='b'*64,table='c'*64)
        contract=dict(inputs=dict(image_store=release['volume'],image_receipt=release['receipt']),software=release)
        raw=json.dumps(dict(nonce='test',software=release)).encode();pin=hashlib.sha256(raw).hexdigest()
        assurance_coverage.software_cut(contract,'test',raw,pin)
        for key in release:
            foreign=json.dumps(dict(nonce='test',software=dict(release,**{key:'f'*64}))).encode()
            with self.assertRaises(ValueError):assurance_coverage.software_cut(contract,'test',foreign,hashlib.sha256(foreign).hexdigest())
        with self.assertRaises(ValueError):assurance_coverage.software_cut(contract,'other',raw,pin)
        with self.assertRaises(ValueError):assurance_coverage.software_cut(contract,'test',raw+' '.encode(),pin)
        from assurance import functional,read,ROOT
        refs=read(ROOT/'release/p0-canonical-full.json')['fragments']
        catalog=read(ROOT/'graph/resources/fragments/guest-auth-catalog.json')
        auth=dict(mode='sso',fragments=refs,journeys={r:'application_sso' for r in refs if 'sso' in catalog[r]})
        plan=dict(functional=functional(auth,False),units=[dict(name='p0v3-vm-'+name,readiness=['exec'])
                                                          for name in ('postgres','keycloak','caddy','valkey')])
        self.assertEqual(len(assurance_coverage.readiness_contract(plan,'edge')),3)
        self.assertEqual(len(assurance_coverage.readiness_contract(plan,'coordinated')),4)
        self.assertFalse(assurance_coverage.readiness_contract(plan,'workplace-install'))
        rows=assurance_coverage.matrix(plan)
        self.assertEqual(len(rows),43)
        self.assertEqual(sum('ui' in r['sources'] for r in rows),6)
        with self.assertRaisesRegex(RuntimeError,'wrong functional inventory'):assurance_coverage.matrix(dict(functional=plan['functional'][:-1]))
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);phase='workplace-restart'
            with flight.capture(root,phase,'e'*64) as port:port.sendall(b'[1,1,1]\n[2,2,2]\n')
            pins={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in root.glob('*.flight.*')}
            self.assertFalse(assurance_coverage.recordings_match(root,phase))
            (root/'result.json').write_text(json.dumps(dict(recordings=pins)))
            self.assertTrue(assurance_coverage.recordings_match(root,phase))
            self.assertFalse(assurance_coverage.recordings_match(root,'workplace-install'))
            stream=root/(phase+'.flight.jsonl.gz')
            stream.write_bytes(gzip.compress(gzip.decompress(stream.read_bytes()).replace(b'workplace-restart',b'workplace-install')))
            self.assertFalse(assurance_coverage.recordings_match(root,phase))
            unbound=assurance_coverage.assess(root,plan)
            for key in ('functional','telemetry','bootAndClientReplay'):self.assertEqual(unbound[key],'unknown')
            nonce='e'*64;results={}
            for lane,group in assurance_coverage.lanes(plan['functional']).items():
                (root/lane).mkdir();results[lane]=dict(nonce=nonce,lane=lane,passed=group)
                (root/lane/'result.json').write_text(json.dumps(results[lane]))
            report=dict(nonce=nonce,results=results,total=43,acceptance=False,mode='coordinated-development')
            (root/'report.json').write_text(json.dumps(report))
            self.assertEqual(assurance_coverage.functional_verdict(root,plan,nonce),'passed')
            self.assertEqual(assurance_coverage.assess(root,plan)['functional'],'unknown')
            results['edge']['passed']=[]
            (root/'edge/result.json').write_text(json.dumps(results['edge']))
            self.assertEqual(assurance_coverage.functional_verdict(root,plan,nonce),'unknown')
            (root/'report.json').unlink();report.update(total=42,mode='diagnostic-only')
            (root/'partial.json').write_text(json.dumps(report))
            self.assertEqual(assurance_coverage.functional_verdict(root,plan,nonce),'failed')

    def test_replay_rejects_foreign_owner_late_and_stale(self):
        log=assurance_coverage.Watches()
        def push(t,act,path=0,step=0,owner=0):
            return log.observe([1,act,path,step,owner,1+t*10**9],31)
        push(0,0);push(0,5,1,0,20);push(0,5,2,0,21)
        push(599,1,1,4,20)
        self.assertFalse(log.errors)
        push(599,1,1,4,20);push(599,1,1,5,21);push(600,1,2,1,21)
        self.assertEqual(dict(log.errors),{'invalid-advance':1,'unbound-proof':1,'late-transition':1})

    def test_no_provider_credit_for_same_boot(self):
        from collections import Counter
        counts=Counter();watch=assurance_coverage.Watches()
        assurance_coverage.provider_evidence('initial',{'witness':{'provider.postgres':'f'*64}},counts,watch)
        self.assertEqual(dict(counts),{'provider.postgres':1})
        counts.clear()
        assurance_coverage.provider_evidence('coordinated',{'events':['P0_COORD provider.valkey']},counts,watch)
        self.assertEqual(dict(counts),{'provider.valkey':1})
        counts.clear()
        events={'events':['P0_CA_CASE provider.keycloak-auth-gateway passed']*2}
        a,b=assurance_coverage.GATEWAY_ACTORS
        for actors in ((a,a),(a,),(b,a,b),(b,0)):
            assurance_coverage.provider_evidence('coordinated',events,counts,watch,actors)
            self.assertFalse(counts)
        assurance_coverage.provider_evidence('coordinated',events,counts,watch,(a,b))
        self.assertEqual(dict(counts),{'provider.keycloak-auth-gateway':1})
        self.assertEqual(assurance_coverage.PHASES['sibling'],('peer','workplace-install','workplace-restart'))

    def test_step_inventory_and_loss_controls(self):
        coverage=assurance_coverage
        self.assertEqual(len(coverage.Steps.names),32)
        held=progress.Journey('seafile.phone-transfer',lambda *_:None)
        seen=[]
        with progress.step_gate(lambda n,mode,name:seen.append((n,mode,name)) or n==1):
            held.once('prepare',lambda:None)
            with self.assertRaises(PermissionError):held.once('outsider',self.fail)
        with self.assertRaises(RuntimeError):held.once('outsider',self.fail)
        self.assertEqual(seen,[(1,'once','prepare'),(2,'once','outsider')])
        # Exercise the real provider adapter, not just a sequence simulator.
        import opensearch_restore
        calls=[];events=[]
        def wrong(*args):
            calls.append(args[:2]);return 200,{}
        with patch.dict(os.environ,P0_PROVIDER_WATCH='1'),patch.object(progress,'event',lambda *row:events.append(row)):
            with self.assertRaisesRegex(RuntimeError,'unconfirmed index creation'):
                opensearch_restore.exercise('initial',b'site',wrong)
            self.assertEqual(calls,[('admin','PUT')])
            self.assertEqual([row[:4] for row in events],[(17,2,1,1),(17,2,1,4)])
            with progress.step_gate(lambda *_:False),self.assertRaises(PermissionError):
                opensearch_restore.exercise('returning',b'site',wrong)
            self.assertEqual(calls,[('admin','PUT')])
        for case,labels in coverage.Steps.names.items():
            key=coverage.case_key(case);record=coverage.Steps();actor=(123,7)
            def emit(kind,n,state):
                self.assertEqual(kind,12);record.observe(key,actor,n,state)
            plan=progress.Journey(case,emit)
            for i,label in enumerate(labels,1):
                self.assertFalse(record.complete(key))
                if label.startswith('?'):
                    values=iter([None]*721+[True]);self.assertTrue(plan.read(label[1:],lambda:next(values),lambda v:v is None,lambda:None))
                    self.assertEqual(record.retries[key,i],721)
                else:plan.once(label,lambda:None)
                with self.assertRaises(RuntimeError):plan.once(label,self.fail)
            plan.finish();self.assertTrue(record.complete(key))
        for phase,indices in [('initial',[0,1,2,7]),('returning',[0,1,2,7]),('coordinated',[3,4,5]),('edge',[6])]:
            record=coverage.ProviderSteps(phase,indices)
            for index in indices:
                names=provider_guard.names(index,phase)
                with self.assertRaises(ValueError):record.observe(index,1,3)
                for i,name in enumerate(names,1):
                    self.assertFalse(record.complete());record.observe(index,i,1)
                    with self.assertRaises(ValueError):record.observe(index,i,1)
                    record.observe(index,i,3)
                    with self.assertRaises(ValueError):record.observe(index,i,1)
                    lost=provider_guard.procedure(index,phase)
                    for before in names[:i-1]:lost.once(before,lambda:None)
                    with self.assertRaises(OSError):lost.once(name,lambda:(_ for _ in ()).throw(OSError()))
                    with self.assertRaises(RuntimeError):lost.once(name,self.fail)
                    with self.assertRaises(RuntimeError):lost.finish()
            self.assertTrue(record.complete())

    def test_step_replay_never_permits_mutation_retry_or_actor_swap(self):
        steps=assurance_coverage.Steps();case=assurance_coverage.case_key('donetick.complete-task')
        for name in ('homeassistant.phone-trigger','jellyfin.phone-play'):
            key=assurance_coverage.case_key(name)
            for ordinal in range(1,7):
                self.assertFalse(steps.complete(key))
                steps.observe(key,(81,32),ordinal,0)
                with self.assertRaises(ValueError):steps.observe(key,(81,32),ordinal,1)
                with self.assertRaises(ValueError):steps.observe(key,(81,33),ordinal,2)
                steps.observe(key,(81,32),ordinal,2)
            self.assertTrue(steps.complete(key))
        import fresh
        stream=fresh.HandoffSteps('donetick.complete-task')
        with patch.object(fresh.progress,'event') as send:
            for i in range(1,7):stream.advance(i)
            with self.assertRaises(RuntimeError):stream.advance(3)
            for call in send.call_args_list:
                kind,idx,status,n,a,b=call.args
                self.assertEqual((kind,idx,a,b),(9,case,0,0))
                steps.boundary(idx,status,n)
        self.assertEqual(steps.handoff[case],6)
        with self.assertRaises(ValueError):steps.boundary(case,6,7)
        steps.boundary(42,6,1);steps.boundary(42,7,1)
        with self.assertRaises(ValueError):steps.boundary(42,6,2)
        for step in range(1,5):
            steps.observe(case,(11,22),step,0)
            with self.assertRaises(ValueError):steps.observe(case,(11,23),step,2)
            if step<4:
                with self.assertRaises(ValueError):steps.observe(case,(11,22),step,1)
            else:
                for _ in range(720):steps.observe(case,(11,22),step,1)
            self.assertFalse(steps.complete(case))
            steps.observe(case,(11,22),step,2)
        self.assertTrue(steps.complete(case));self.assertEqual(steps.retries[case,4],720)
        with self.assertRaises(ValueError):steps.observe(case,(11,22),4,0)

    def test_http_observation_requires_actual_context_end(self):
        window=assurance_coverage.HTTPWindows();actor=(123,1)
        def observe(kind,n,value=0):window.observe(actor,kind,n,value)
        observe(13,1);observe(13,2);observe(4,1,106);observe(14,1,1)
        with self.assertRaises(ValueError):observe(14,1,2)
        with self.assertRaises(ValueError):observe(16,1,1)
        with self.assertRaises(ValueError):observe(15,1,0)
        with self.assertRaises(ValueError):observe(10,1)
        observe(15,1,1)
        with self.assertRaises(ValueError):observe(16,1,2)
        with self.assertRaises(ValueError):observe(6,1)
        with self.assertRaises(ValueError):observe(10,1)
        observe(16,1,1)
        with self.assertRaises(ValueError):observe(16,1,1)
        observe(4,2,201);observe(14,2,2);observe(5,2,403);observe(6,2);observe(15,2);observe(10,1)
        with self.assertRaises(ValueError):observe(13,1)
        self.assertFalse(window.owner or window.unfinished or window.contexts)

    def test_per_sender_sequence_ownership_and_seal(self):
        def replay(*,swap=False,missing=False,wrong=False,old=False):
            errors=[];sources=assurance_coverage.Producers()
            def send(kind,*row):
                checked=flight.decode(json.dumps([1,100,kind,*row]).encode())
                return sources.observe(kind,checked[3:],100,errors.append)
            send(18,14,0,0,0,0,15)
            self.assertEqual(send(13,10,2,1,0,0,16,14,2),[10,2,1,0,0,16])
            send(11,4,1,1,1,1,17,14,3);send(18,14,1,2,0,0,18)
            send(18,10,0,0,0,0,11);send(18,12,0,0,0,0,13)
            data=[50,4,10,0,0,60]
            self.assertEqual(send(8,*data,*([] if old else [10,2])),data)
            send(8,51,7,10,0,0,61,12,2)
            send(8,50,4,10,1,0,62,12 if swap else 10,4 if missing else 3)
            send(8,51,7,10,1,0,63,10 if swap else 12,3)
            send(18,12,1,1 if wrong else 2,0,0,64);send(18,10,1,3 if wrong else 2,0,0,64)
            self.assertFalse(sources.live)
            return errors
        self.assertEqual(replay(),[])
        self.assertEqual(replay(swap=True),['producer-swap']*2)
        self.assertIn('producer-order',replay(missing=True))
        self.assertEqual(replay(wrong=True),['producer-tail']*2)
        self.assertIn('producer-unattributed',replay(old=True))
        with self.assertRaises(ValueError):flight.decode(b'[1,3,8,1,1,10,0,0,4,2,2]')
        for action,value in ((1,65535),(2,0),(3,0)):
            flight.decode(json.dumps([1,3,8,1,1,26,action,value,2,2,2]).encode())
        for action,value in ((0,0),(1,65536),(3,1),(4,0)):
            with self.assertRaises(ValueError):flight.decode(json.dumps([1,3,8,1,1,26,action,value,2,2,2]).encode())

    def test_source_seal_and_cadence(self):
        groups=sorted(assurance_coverage.GROUPS)
        def verify(*,missing=False,late=False,wrong=False):
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);phase='workplace-install';nonce='b'*64
                with flight.capture(root,phase,nonce) as peer:
                    events=[[1]]+[[16,k,0,0] for k in groups]
                    events.extend([[19,4] if k==19 else [k,*([0]*flight.WIDTH[k])] for k in groups if k!=15])
                    events.extend([[16,k,1,int(k!=15)+int(wrong and k==3)] for k in groups if not (missing and k==15)])
                    events.append([2])
                    for n,row in enumerate(events,1):
                        stamp=n+(3*10**9 if late and row==[2] else 0)
                        peer.sendall((json.dumps([n,stamp,*row])+'\n').encode())
                (root/(phase+'.shutdown')).write_text(json.dumps(dict(phase=phase,nonce=nonce,terminal='done')))
                return assurance_coverage.inspect(root,phase,nonce)['gaps']
        self.assertFalse(verify())
        self.assertIn('source-incomplete',verify(missing=True))
        self.assertIn('source-tail',verify(wrong=True))
        self.assertIn('resource-cadence',verify(late=True))

    def test_attached_launcher_requires_explicit_empty_tail(self):
        # Real handshake: no first event must not make an abrupt exit invisible.
        for body,expected in [('pass',[]),('os._exit(0)',[19]),('p.diagnostic(22,1)',[18]),
                              ("with p.operation('phone'):pass\np.write('proof',f'{os.getpid()}:detach:0'.encode());os._exit(0)",[19])]:
            rows=[]
            with tempfile.TemporaryDirectory() as tmp,progress.channels(tmp) as (mounts,pipes),patch.object(progress,'event',lambda *r:rows.append(r)):
                child='''import os,sys
sys.path.insert(0,sys.argv[1]);import progress as p
p.CHANNEL=p.Path(sys.argv[2]);os.environ['P0_CA_SUPERVISED']='1';p.STALL=3
assert p.bound(20) is None
'''+body
                progress.run([sys.executable,'-IB','-c',child,str(HERE),mounts[0].split(':')[0].split('=',1)[1]],pipes,check=True)
            self.assertEqual([r[1] for r in rows if r[0]==13],expected)
            self.assertFalse(any(r[0]==7 and r[2]==1 for r in rows))

    def test_attachment_requires_reader_response(self):
        with tempfile.TemporaryDirectory() as tmp,progress.channels(tmp) as (mounts,pipes):
            folder=Path(mounts[0].split(':')[0].split('=',1)[1])
            with patch.dict(os.environ,P0_CA_SUPERVISED='1'),patch.object(progress,'CHANNEL',folder),patch.object(progress,'STALL',.04):
                with self.assertRaisesRegex(RuntimeError,'attachment failed'):progress.bound(20)
        rows=[]
        with tempfile.TemporaryDirectory() as tmp,progress.channels(tmp) as (mounts,pipes),patch.object(progress,'event',lambda *r:rows.append(r)):
            child='''import os,sys
sys.path.insert(0,sys.argv[1]);import progress as p
p.CHANNEL=p.Path(sys.argv[2]);os.environ['P0_CA_SUPERVISED']='1';p.STALL=3
assert p.bound(20) is None
with p.operation('phone'):p.diagnostic(22,1)
p.diagnostic(22,2)
'''
            progress.run([sys.executable,'-IB','-c',child,str(Path(progress.__file__).parent),mounts[0].split(':')[0].split('=',1)[1]],pipes,check=True)
        self.assertEqual([r for r in rows if r[0]==13],[])
        self.assertEqual(sum(r[0]==8 for r in rows),2)

    def test_combined_memory_and_import_credential(self):
        from elastic_memory import guest_args
        scripts=HERE.parents[1]/'image/tests'
        for phase,observer,arguments in [('coordinated','assurance-observer.sh',('journey','coordinated')),
                                         ('returning','assurance-observer.sh',('cold-providers','returning')),
                                         ('edge','assurance-edge.sh',('edge-reload',)),
                                         ('peer','sibling-observer.sh',('fixture','matrix-restore'))]:
            with self.subTest(phase=phase):
                args=ovmf_test.diagnostics('services',scripts/observer,observer_args=arguments,independent=True,
                                           observer_uart=phase=='peer',flight=True)
                final=guest_args(4,import_watch=True)+args
                mounted=guest_args(4,import_watch=True,image_store='a'*64)+args
                ovmf_test.check_flight_credentials(mounted,image_store='a'*64)
                with self.assertRaisesRegex(RuntimeError,'conflicting'):ovmf_test.check_flight_credentials(mounted,image_store='b'*64)
                for invalid in (True,'','A'*64,'a'*63+'\n'):
                    with self.assertRaises(ValueError):guest_args(4,import_watch=True,image_store=invalid)
                with self.assertRaisesRegex(RuntimeError,'conflicting'):ovmf_test.check_flight_credentials(mounted)
                with self.assertRaisesRegex(RuntimeError,'conflicting'):ovmf_test.check_flight_credentials(final,image_store='a'*64)
                ovmf_test.check_flight_credentials(final)
                with self.assertRaisesRegex(RuntimeError,'duplicate'):ovmf_test.check_flight_credentials(final+guest_args(4))
                with self.assertRaisesRegex(RuntimeError,'missing or conflicting'):ovmf_test.check_flight_credentials(guest_args(4)+args)
        with self.assertRaises(ValueError):guest_args(4,maintenance=True,import_watch=True)

    def test_boot_replay_requires_ordered_verified_checkpoints(self):
        replay=assurance_coverage.BootWatch('coordinated')
        def feed(n,t,act,code=0,step=0,owner=0):
            replay.observe([n,t*10**9,act,code,step,owner],t*10**9)
        feed(1,0,0);feed(2,599,1,1);feed(3,1198,4,1,4,12)
        self.assertFalse(replay.errors)
        feed(4,1798,7)
        self.assertEqual(replay.errors['late-boot-progress'],1)
        with self.assertRaises(ValueError):feed(5,1799,9)
        replay=assurance_coverage.BootWatch('coordinated');feed(1,0,0);feed(2,2,1,1)
        with self.assertRaises(ValueError):feed(3,5,1,1)

    def test_disk_sync_cannot_mask_or_delay_acquisition(self):
        import threading
        clock=flight.Drain();other=flight.Drain()
        with patch.object(flight.time,'monotonic',return_value=0) as now:
            clock.start();other.start()
            for stamp in (599,1198,1797):
                now.return_value=stamp
                clock.written()
                self.assertEqual(clock.until,stamp+600)
            self.assertEqual(other.until,600)
            now.return_value=2397
            clock.written();clock.start()
            self.assertFalse(clock.wait(threading.current_thread()))
        entered=threading.Event();release=threading.Event();sampled=threading.Event()
        def sync(_):
            entered.set();release.wait(6)
        def sample():
            if entered.is_set():sampled.set()
            return []
        with tempfile.TemporaryDirectory() as tmp,patch.object(flight.os,'fdatasync',sync),patch.object(flight,'sample',sample):
            with flight.capture(Path(tmp),'probe','a'*64) as peer:
                try:
                    peer.sendall(b'[1,1,1]\n')
                    self.assertTrue(entered.wait(3) and sampled.wait(3))
                    peer.sendall(b'[2,2,2]\n')
                finally:release.set()
            self.assertEqual(json.loads((Path(tmp)/'probe.flight.summary').read_text())['gaps'],0)
            entered.clear();release.clear()
            with self.assertRaisesRegex(OSError,'incomplete flight archive'):
                with flight.Archive(Path(tmp)/'saturated',capacity=1) as writer:
                    try:
                        writer.flush();self.assertTrue(entered.wait(3))
                        writer.flush();writer.flush();self.assertTrue(writer.failed.is_set())
                    finally:release.set()

    def test_dead_fifo_cannot_remove_deadline(self):
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,P0_CA_SUPERVISED='1'),patch.object(progress,'CHANNEL',Path(tmp)):
            for name in ('proof','events'):os.mkfifo(Path(tmp)/name)
            with self.assertRaises(OSError):progress.bound(30)

    def test_supervised_wait_policy(self):
        # Tripwire for direct browser defaults, bounded polling and hard
        # monotonic interaction cutoffs. Auth TTLs and product assertions
        # still apply. Standalone diagnostics do not use this supervisor.
        root=HERE.parent/'journeys';violations=[]
        for path in [*(root.glob('*/*.cjs')),HERE/'gateway.cjs',HERE/'identity.cjs',HERE/'browser.cjs']:
            if path.name.startswith('test') or path.parent.name in ('openbao','ntfy') or path.name in ('vm-load.cjs','inspect-catalog.cjs'):continue
            text=path.read_text()
            if 'supervision.' in text and 'const supervision=' not in text:violations.append(path.name+':missing-import')
            for n,line in enumerate(text.splitlines(),1):
                if re.search(r'for\s*\(let i=0;i<\d+|\.setDefault(?:Navigation)?Timeout\(\s*[1-9]|performance\.now\(\)\s*\+\s*\d{4,}|timeout:\s*[1-9]\d{3,}',line):
                    violations.append(f'{path.parent.name}/{path.name}:{n}')
        for name in ('element/android','homeassistant/android','jellyfin/android','livekit/phone','mastodon/android','seafile/android_vm'):
            for n,line in enumerate((root/(name+'.py')).read_text().splitlines(),1):
                if re.search(r'(?:end|deadline)\s*=\s*time.monotonic\(\)\s*\+',line):violations.append(f'{name}:{n}')
        self.assertEqual(violations,[])

    def test_unattached_and_sealed_owners_never_advance(self):
        rows=[]
        with tempfile.TemporaryDirectory() as tmp,progress.channels(tmp) as (mounts,pipes),patch.object(progress,'event',lambda *row: rows.append(row)):
            path=mounts[0].split(':')[0].split('=')[1]
            child='''import sys
with open(sys.argv[1]+"/proof","w") as f:
    for msg in ("2:browser:begin","2:browser:launched","1:hello:"+"a"*32,"1:phone:begin","1:phone:end:0","1:seal:0","1:browser:begin","1:browser:launched"):
        print(msg,file=f)
'''
            progress.run([sys.executable,'-IB','-c',child,path],pipes,check=True)
        self.assertFalse(any(row[0]==7 and row[2]==1 for row in rows))
        self.assertEqual([row[3] for row in rows if row[:2]==(13,23)],[2,2,1,1])

    def test_tail_loss_on_success(self):
        rows=[]
        with tempfile.TemporaryDirectory() as tmp,progress.channels(tmp) as (mounts,pipes),patch.object(progress,'event',lambda *row: rows.append(row)):
            path=mounts[0].split(':')[0].split('=')[1]
            child='import sys;f=open(sys.argv[1]+"/proof","w");print("1:hello:"+"a"*32,file=f);print("1:phone:begin",file=f);print("1:phone:end:3",file=f)'
            result=progress.run([sys.executable,'-IB','-c',child,path],pipes,check=True)
            self.assertEqual(result.returncode,0)
            self.assertCountEqual([row[1] for row in rows if row[0]==13],[18,19])  # Count mismatch AND missing final seal.

    def test_independent_process_stall(self):
        with tempfile.TemporaryDirectory() as tmp, progress.channels(tmp) as (mounts,pipes), patch.object(progress,'STALL',.25):
            path=mounts[0].split(':')[0].split('=')[1]
            child='import os,sys,time;f=open(sys.argv[1]+"/events","w");\nwhile True:\n print("1 1 1 1 1",file=f,flush=True);time.sleep(.02)'
            with self.assertRaises(subprocess.TimeoutExpired):
                progress.run([sys.executable,'-IB','-c',child,path],pipes,check=True)

    def test_slow_progress_and_real_exit(self):
        with tempfile.TemporaryDirectory() as tmp, progress.channels(tmp) as (mounts,pipes), patch.object(progress,'STALL',1):
            path=mounts[0].split(':')[0].split('=')[1]
            child='import sys,time;f=open(sys.argv[1]+"/proof","w");\nprint("1:hello:"+"b"*32,file=f);print("1:emulator:begin",file=f,flush=True)\nfor s in ("adb","boot","packages"):\n time.sleep(.45);print("1:emulator:"+s,file=f,flush=True)\nprint("1:emulator:end:0",file=f,flush=True);sys.exit(7)'
            result=progress.run([sys.executable,'-IB','-c',child,path],pipes)
            self.assertEqual(result.returncode,7)

    def test_private_projection_and_persistent_gap(self):
        raw=dict(MESSAGE='never-persist',UNIT='p0-ca.service',_PID='1',PRIORITY='5',__MONOTONIC_TIMESTAMP='222')
        record=flight_guest.project(raw)
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            with flight.capture(folder,'example','1'*64) as peer:
                peer.sendall(b'[1,10,1]\nnever-persist\n'+json.dumps([3,20,*record]).encode()+b'\n[4,21,2]\n')
            value=gzip.decompress((folder/'example.flight.jsonl.gz').read_bytes())
            self.assertNotIn(b'never-persist',value)
            self.assertIn(b'sequence-gap',value)
            self.assertEqual(json.loads((folder/'example.flight.summary').read_text())['gaps'],2)

    def test_no_implicit_credit_for_truncated_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            with flight.capture(Path(tmp),'boot','a'*64) as peer:peer.sendall(b'[1,100,1]\n[2,200')
            self.assertGreater(json.loads((Path(tmp)/'boot.flight.summary').read_text())['gaps'],0)

"""Offline controls: fixture transaction and failure protocol, not VM evidence."""
import ast
import hashlib
import os
from pathlib import Path
import select
import shutil
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

import guest_trial
import rehearse


class TrialTest(unittest.TestCase):
    def test_rehearsal_checks_the_actual_destination_not_a_different_mount(self):
        with patch.object(sp,'run') as processes, patch.object(sp,'check_output') as mount, \
             patch.object(shutil,'disk_usage') as space:
            processes.return_value.returncode=1
            for unsafe in ('local','/mnt/stack','/mnt/stack/name','/mnt/stack/../other/out','/tmp/a/b'):
                with self.assertRaisesRegex(ValueError,'private stack'):
                    rehearse.preflight(Path(unsafe))
            mount.assert_not_called()
            stage=Path('/mnt/stack/example/offline')
            mount.return_value=b'/dev/other ext4\n'
            with self.assertRaisesRegex(ValueError,'wrong rehearsal storage'):
                rehearse.preflight(stage)
            space.assert_not_called()
            mount.return_value=b'/dev/sdb1 ext4\n'
            space.return_value.free=rehearse.VM_RESERVE-1
            with self.assertRaisesRegex(ValueError,'low scratch space'):
                rehearse.preflight(stage)
            space.assert_called_once_with(stage.parent)

    def test_memory_wait_only_before_a_new_boot_and_rechecks_exclusivity(self):
        stage=Path('/mnt/stack/example/offline')
        floor=40*1024**2
        with patch.object(rehearse,'check_destination') as check, \
             patch.object(rehearse,'available_kib',side_effect=[floor-1,floor-1,floor,floor-1]), \
             patch.object(rehearse.time,'sleep') as sleep:
            with self.assertRaisesRegex(ValueError,'low host memory'):
                rehearse.preflight(stage)
            sleep.assert_not_called()
            rehearse.preflight(stage,before_boot=True)
            sleep.assert_called_once_with(10)
            self.assertEqual(check.call_count,3)
            check.side_effect=[None,ValueError('competing VM')]
            with self.assertRaisesRegex(ValueError,'competing VM'):
                rehearse.preflight(stage,before_boot=True)

    def test_memory_wait_bounded_and_malformed_sample_not_retried(self):
        stage=Path('/mnt/stack/example/offline')
        with patch.object(rehearse,'check_destination'), patch.object(rehearse.time,'sleep') as sleep, \
             patch.object(rehearse.time,'monotonic',side_effect=[0,298,300,301]), \
             patch.object(Path,'read_text',return_value='MemAvailable: 39000000 kB') as read:
            with self.assertRaisesRegex(ValueError,'low host memory'):
                rehearse.preflight(stage,before_boot=True)
            sleep.assert_called_once_with(2)
            read.return_value='MemAvailable: 42000000 B'
            with self.assertRaisesRegex(ValueError,'invalid available memory'):
                rehearse.preflight(stage,before_boot=True)
            self.assertEqual(sleep.call_count,1)

    def test_standalone_clones_need_allocated_bytes_above_boot_reserve(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(shutil, 'disk_usage') as usage:
            paths = [Path(tmp)/name for name in ('a','b','c','d')]
            for path in paths:
                with path.open('xb') as f:
                    f.write(b'x'*4096)
                    f.truncate(1024**3)
            allocated = sum(p.stat().st_blocks * 512 for p in paths)
            self.assertTrue(0 < allocated < 4*1024**3)
            usage.return_value.free = rehearse.VM_RESERVE + allocated - 1
            with self.assertRaisesRegex(ValueError, 'standalone copies'):
                rehearse.check_capacity(Path(tmp),paths)
            usage.return_value.free += 1
            rehearse.check_capacity(Path(tmp),paths)

    def test_observer_is_read_only_return_not_setup(self):
        with tempfile.TemporaryDirectory() as tmp:
            old=Path.cwd()
            try:
                os.chdir(tmp)
                Path('run').mkdir()
                template=(Path(__file__).resolve().parent/'observe.sh').read_text()
                with self.assertRaisesRegex(RuntimeError,'missing owner witness'):guest_trial.observer(template)
                path=guest_trial.observer(rehearse.completion_script(template,'9'*64))
                text=path.read_text()
                sp.run(['bash','-n',path],check=True)
                diagnostic=guest_trial.diagnostics('services',path,2000,independent=True,observer_uart=True)
                args=diagnostic+guest_trial.guest_args(10)
                self.assertLessEqual(sum(len(v.encode())+1 for v in args if v.startswith('type=11,'))+4096,65525)
            finally:
                os.chdir(old)
        self.assertEqual(text.count('pw-workplace-edge'),1)
        self.assertEqual(text.count("assert digest == '"+'9'*64+"'"),1)
        self.assertLess(text.index('title,_=acknowledged('),text.index("print('CUT-TASK'"))
        self.assertNotIn('owner-access',text)
        self.assertNotIn('p0-commission-v1',text)
        source=(Path(__file__).resolve().parents[1]/'full_stack/database_probe.py').read_text()
        check=text.index("python3 -IB - workplace >/dev/null 2>&1 <<'END_PUBLIC_DATABASE_PROBE'")
        self.assertLess(text.index("printf 'return\\n' | cmp -s - /run/p0-recorder-boot"),check)
        self.assertLess(text.index('cat /run/secrets/recorder-boot | cmp -s - /run/p0-recorder-boot'),check)
        self.assertEqual(text.split("<<'END_PUBLIC_DATABASE_PROBE'\n")[1].split('\nEND_PUBLIC_DATABASE_PROBE\n')[0],source)
        self.assertLess(check,text.index("printf 'CUT-DATABASES"))
        self.assertLess(text.index("printf 'CUT-DATABASES"),text.index("print('CUT-SHARED'"))
        for section in text.split("<<'PY'\n")[1:]:ast.parse(section.split('\nPY\n')[0])

    def test_original_shared_records_not_legacy_table_counts(self):
        import json,re
        body=(Path(__file__).parent/'observe.sh').read_text()
        code=body[body.index("dashboard=json.loads"):body.index("print('CUT-SHARED'")]
        panel={'title':'Self-scrape CPU','datasource':{'uid':'p0-prometheus'},
               'targets':[{'expr':'process_cpu_seconds_total{instance="prometheus:9090",job="prometheus"}'}]}
        rows={'grafana':json.dumps(['a1',{'title':'Scrape readings 123456abcdef','panels':[panel]}]),
              'jupyterhub':b'1\n','recorder':b'input_boolean.hall_switch|17\ninput_boolean.porch_lamp|18\n'}
        def check(**changes):
            def query(db,sql):
                if db=='grafana':
                    self.assertIn('public.resource',sql)
                    self.assertIn('{spec,title}',sql)
                return (rows|changes)[db]
            env=dict(query=query,json=json,re=re,hashlib=hashlib)
            exec(code,env)
            return env['shared']
        original=check()
        self.assertNotEqual(check(jupyterhub=b'2\n'),original)
        self.assertNotEqual(check(recorder=rows['recorder'].replace(b'18',b'80')),original)
        self.assertNotEqual(check(grafana=rows['grafana'].replace('a1','a2')),original)
        with self.assertRaises(AssertionError):check(grafana=rows['grafana'].replace('p0-prometheus','other'))
        with self.assertRaises(AssertionError):check(recorder=b'input_boolean.hall_switch|17\n')
        with self.assertRaises(AssertionError):check(jupyterhub=b'')

    def test_only_after_framed_guest_start(self):
        from unittest.mock import Mock
        wire,proc,memory=Mock(),Mock(),Mock()
        memory.failure=None
        proc.poll.return_value=None
        marker=b'CUT-LEDGER'
        line=marker+b' '+b'1'*64+b'\n'
        wire.recv.side_effect=[b'firmware output\r\n'+line,b'\x1b[H\nCUT-ST',b'ART\n'+line]
        with patch('builtins.print') as output:
            guest_trial.readback(wire,proc,memory,marker,1)
        self.assertEqual(wire.recv.call_count,3)
        self.assertEqual(output.call_count,2)
        wire.sendall.assert_called_once_with(b'+')
        wire.recv.side_effect=[b'CUT-START\nunknown\n'+line]
        with self.assertRaisesRegex(RuntimeError,'bad observer frame'):
            guest_trial.readback(wire,proc,memory,marker,1)

    def test_no_torn_extra_or_cross_phase_receipt_before_fault_or_ack(self):
        from unittest.mock import Mock
        uid = b'11111111-2222-4333-8444-555555555555'
        pin = b'a'*64
        for marker in (b'CUT-INTERRUPT', b'CUT-LEDGER', *guest_trial.COMPONENTS.values()):
            result = marker+b' '+pin+b'\n'
            for body in (result+b'CUT-F', result+b'CUT-FAIL 19\n', marker+b' '+uid+b'\n',
                         b'CUT-TASK\n'+result, result+result, result.replace(b' ', b'  ')):
                wire,proc,memory = Mock(),Mock(),Mock()
                memory.failure = None
                proc.poll.return_value = None
                wire.recv.side_effect = [b'CUT-START\n'+body]
                with self.subTest(marker=marker), patch('builtins.print'), self.assertRaisesRegex(RuntimeError, 'invalid observer'):
                    guest_trial.readback(wire,proc,memory,marker,1,expected=pin if marker in guest_trial.COMPONENTS.values() else None)
                wire.sendall.assert_not_called()
                memory.check.assert_not_called()

    def test_return_requires_ordered_role_and_original_device_witnesses(self):
        from unittest.mock import Mock
        uid = b'11111111-2222-4333-8444-555555555555'
        pin = b'1'*64
        result = b'CUT-WORKPLACE '+uid+b' '+uid.replace(b'1',b'2')+2*(b' '+pin)+b'\n'
        home = b'CUT-LANES\nCUT-HOME\n'
        device = b'CUT-DECRYPT\nCUT-DECRYPTED '+pin+b'\n'
        for body,ok in ((home+device+result, True), (home+result, False), (home+device[:12]+result, False),
                        (home+device.replace(pin,b'2'*64)+result, False), (home+home+device+result,False),
                        (b'CUT-HOME\nCUT-LANES\n'+device+result,False), (home+device+result.replace(uid,pin),False)):
            wire,proc,memory,port = Mock(),Mock(),Mock(),Mock()
            memory.failure = None
            proc.poll.return_value = None
            wire.recv.side_effect = [b'CUT-START\n'+body]
            chat = {'expected':{'digest':pin.decode()}, 'event':{}}
            with patch('builtins.print'):
                if ok:
                    guest_trial.readback(wire,proc,memory,b'CUT-WORKPLACE',4,chat=chat,port=port)
                    wire.sendall.assert_called_once_with(b'+')
                    self.assertTrue(chat['delivered'])
                else:
                    with self.assertRaisesRegex(RuntimeError,'invalid observer'):
                        guest_trial.readback(wire,proc,memory,b'CUT-WORKPLACE',4,chat=chat,port=port)
                    wire.sendall.assert_not_called()

    def test_return_requires_database_admission_before_original_records(self):
        from unittest.mock import Mock
        uid=b'11111111-2222-4333-8444-555555555555'
        result=b'CUT-SERVICES '+uid+5*(b' '+b'1'*64)+b'\n'
        records=b'CUT-SHARED\nCUT-TASK\nCUT-NOTEBOOK\nCUT-ISSUER\nCUT-ACCOUNTS\n'
        marker=b'CUT-DATABASES\n'
        for body in (marker+records,records,marker+marker+records,records+marker):
            wire,proc,memory=Mock(),Mock(),Mock()
            proc.poll.return_value=None;memory.failure=None
            wire.recv.side_effect=[b'CUT-START\n'+body+result]
            with patch('builtins.print'):
                if body==marker+records:
                    guest_trial.readback(wire,proc,memory,b'CUT-SERVICES',6)
                    wire.sendall.assert_called_once_with(b'+')
                else:
                    with self.assertRaisesRegex(RuntimeError,'invalid observer'):
                        guest_trial.readback(wire,proc,memory,b'CUT-SERVICES',6)
                    wire.sendall.assert_not_called()

    def test_only_fixed_maintenance_progress_without_success(self):
        from unittest.mock import Mock
        for marker,category,error in [(b'CUT-SCHEMA',b'wal','CUT-FAIL 900'),
                                      (b'CUT-PARTIAL',b'foreign','invalid observer record'),
                                      (b'CUT-LEDGER',b'ready','invalid observer record')]:
            wire,proc,memory=Mock(),Mock(),Mock()
            memory.failure=None
            proc.poll.return_value=None
            wire.recv.side_effect=[b'CUT-START\nCUT-PG '+category+b'\nCUT-FAIL 900\n']
            with patch('builtins.print') as output, self.assertRaisesRegex(RuntimeError,error):
                guest_trial.readback(wire,proc,memory,marker,2)
            self.assertNotIn('foreign',str(output.call_args_list))

    def test_clean_shutdown_must_precede_schema_receipt(self):
        from unittest.mock import Mock
        ready=b'CUT-START\n'+b''.join(b'CUT-PG '+s+b'\n' for s in b'storage isolated started ready'.split())
        closed=b''.join(b'CUT-PG '+s+b'\n' for s in b'checked stopped exited closed'.split())
        result=b' '+b'1'*64+b' '+b'2'*64+b'\n'
        for marker,extra,ok in ((b'CUT-SCHEMA',closed,True),(b'CUT-SCHEMA',b'CUT-PG checked\n',False),
                                (b'CUT-SCHEMA',b'CUT-PG closed\n',False),(b'CUT-PARTIAL',b'',True)):
            wire,proc,memory=Mock(),Mock(),Mock()
            proc.poll.return_value=None;memory.failure=None
            wire.recv.side_effect=[ready+extra+marker+result[:-1],b'\n']
            with self.subTest(marker=marker,extra=extra), patch('builtins.print'):
                if ok:guest_trial.readback(wire,proc,memory,marker,2)
                else:
                    with self.assertRaisesRegex(RuntimeError,'invalid observer record'):
                        guest_trial.readback(wire,proc,memory,marker,2)
                if ok and marker==b'CUT-SCHEMA':wire.sendall.assert_called_once_with(b'+')
                else:wire.sendall.assert_not_called()

    def test_application_markers_are_bound_not_pooled(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            ids=['11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222']
            (d/'bindings').mkdir()
            for name,uid in zip(['lane.id','parked.id'],ids):
                rehearse.g.durable(d/name,uid.encode())
            actors=hashlib.sha256(b'[{},{}]').hexdigest()
            sha=hashlib.sha256(b'task').hexdigest()
            msg=f'CUT-SERVICES aaaaaaaa-1111-4444-8888-333333333333 {sha} notebook issuer accounts {"3"*64}\nCUT-WORKPLACE {ids[0]} {ids[1]} matrix {actors}\n'
            def check(task,prior):
                return rehearse.returning(None,None,d,task,prior,completion='7'*64)
            with patch.object(rehearse,'run',return_value=msg) as run,patch('archive.records'):
                proof=check('task',None)
                run.assert_called_once_with(None,None,'return',chat=None,completion='7'*64)
                with self.assertRaises(ValueError):check('other',proof)
                with self.assertRaises(ValueError):check('task',dict(proof,matrix='new'))
                with self.assertRaises(ValueError):check('task',dict(proof,shared='4'*64))
                (d/'lane.id').write_bytes(ids[0].encode()+b'\n')
                with self.assertRaisesRegex(ValueError,'receipt size'):check('task',proof)
                (d/'lane.id').unlink();(d/'lane.id').symlink_to('parked.id')
                with self.assertRaises(ValueError):check('task',proof)
            with self.assertRaises(ValueError):rehearse.extract(msg+msg,'SERVICES')

    def test_maintenance_receipt_requires_sealed_history_not_a_new_baseline(self):
        for name in ('observe.sh','schema.sh'):
            template=(Path(__file__).parent/name).read_text()
            for bad in [None,'1'*63,'x'*64,'1'*64+'\n']:
                with self.assertRaisesRegex(ValueError,'owner completion'):rehearse.completion_script(template,bad)
            for bad in [template*2, template.replace('=acknowledged(','=other('), '']:
                with self.assertRaisesRegex(ValueError,'witness framing'):rehearse.completion_script(bad,'1'*64)
        with patch.object(rehearse,'run',return_value='CUT-SCHEMA task '+'2'*64+'\n') as run:
            with self.assertRaisesRegex(ValueError,'different acknowledged'):
                rehearse.schema(None,None,'db-check','task','1'*64)
            run.assert_called_once_with(None,None,'db-check',completion='1'*64)

    @unittest.skipUnless(all(shutil.which(tool) for tool in ('initdb','pg_ctl','psql')),'requires PostgreSQL binaries')
    def test_partial_schema_commit_requires_explicit_reversal(self):
        # The same synthetic browser history is exercised by test-completion.cjs.
        pin='cc1de630221a71c25b96f1c5560fe96ef37884759c925983d53429d5c531b81d'
        rendered=rehearse.completion_script((Path(__file__).parent/'schema.sh').read_text(),pin)
        script=rendered.split("<<'PY'\n")[1].split('\nPY\n')[0]
        script=script.replace("wire=open(3,'w',closefd=False)","wire=sys.stdout")
        script=script.replace("client=['podman','exec','-i',sys.argv[2],'psql']","client=['psql','-h',sys.argv[2]]")
        self.assertNotIn('podman',script)
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
            env={k:v for k,v in os.environ.items() if not k.startswith('PG')}
            def run(*args,sql=None):
                sp.run(args,cwd=tmp,env=env,input=sql,text=True,check=True,stdout=sp.DEVNULL,timeout=30)
            run('initdb','-U','postgres','-D','data','--locale=C','-E','UTF8','--auth-local=trust','--auth-host=reject')
            run('pg_ctl','-D','data','-l','log','-o',f"-k {tmp} -c listen_addresses=",'-w','start')
            sql='''CREATE ROLE donetick LOGIN; CREATE DATABASE donetick OWNER donetick;
                \\connect donetick
                SET ROLE donetick;
                CREATE TABLE users(id INTEGER, username TEXT);
                CREATE TABLE chores(id INTEGER, name TEXT, assigned_to INTEGER, frequency_type TEXT, next_due_date timestamptz);
                CREATE TABLE chore_histories(id INTEGER, chore_id INTEGER, completed_by INTEGER, assigned_to INTEGER,
                                             status INTEGER, due_date timestamptz, performed_at timestamptz);
                INSERT INTO users VALUES (7,'taskdoer');
                INSERT INTO chores VALUES (42,'Water basil 123456abcd',7,'daily','2027-01-16 08:00:00+00');
                INSERT INTO chore_histories VALUES (1,42,7,7,1,'2027-01-15 08:00:00+00','2027-01-15 08:00:30.123456+00');'''
            def invoke(mode, *, refused=False):
                with sp.Popen([sys.executable,'-IB','-c',script,mode,tmp],stdout=sp.PIPE,cwd=tmp,env=env) as proc:
                    try:
                        self.assertTrue(select.select([proc.stdout],[],[],10)[0])
                        frame=proc.stdout.readline()
                        if refused:
                            self.assertRegex(frame,rb'^CUT-FAIL 1[0-9]{3}\n$')
                            self.assertNotEqual(proc.wait(5),0)
                            return
                        label,task,completion=frame.split()
                        if mode=='db-interrupt':
                            self.assertEqual(label,b'CUT-PARTIAL')
                            proc.kill()
                            self.assertEqual(proc.wait(5),-9)
                        else:
                            self.assertEqual(label,b'CUT-SCHEMA')
                            self.assertEqual(proc.wait(5),0)
                        return task,completion
                    finally:
                        if proc.poll() is None:proc.kill()
            try:
                run('psql','-X','-v','ON_ERROR_STOP=1','-U','postgres','-h',tmp,'-d','postgres',sql=sql)
                before=invoke('db-check')
                self.assertEqual(before[1],pin.encode())
                for table,bad,restore in [
                    ('chore_histories','status=2','status=1'),
                    ('chore_histories','assigned_to=8','assigned_to=7'),
                    ('chores','assigned_to=NULL','assigned_to=7'),
                    ('chores',"frequency_type='weekly'","frequency_type='daily'"),
                    ('chores',"next_due_date=next_due_date-interval '24 hours'","next_due_date=next_due_date+interval '24 hours'"),
                    ('chore_histories',"performed_at=performed_at+interval '1 microsecond'","performed_at=performed_at-interval '1 microsecond'"),
                    ('chore_histories','id=2','id=1')]:
                    with self.subTest(bad=bad):
                        for change in (bad,restore):
                            run('psql','-X','-v','ON_ERROR_STOP=1','-U','postgres','-h',tmp,'-d','donetick',sql=f'UPDATE {table} SET {change};')
                            if change==bad:invoke('db-up',refused=True)
                        self.assertEqual(invoke('db-check'),before)  # no DDL on a different completion
                for table,bad,restore in [
                    ('chore_histories',"2,42,7,7,2,NULL,NULL",'id=2'),
                    ('chores',"43,'Water basil 123456abcd',7,'daily',NULL",'id=43')]:
                    with self.subTest(extra=table):
                        query=('psql','-X','-v','ON_ERROR_STOP=1','-U','postgres','-h',tmp,'-d','donetick')
                        run(*query,sql=f'INSERT INTO {table} VALUES ({bad});')
                        invoke('db-interrupt',refused=True)
                        run(*query,sql=f'DELETE FROM {table} WHERE {restore};')
                        self.assertEqual(invoke('db-check'),before)
                for mode in ('db-interrupt','db-verify','db-reverse','db-check','db-up','db-verify'):
                    self.assertEqual(invoke(mode),before)
            finally:
                run('pg_ctl','-D','data','-m','fast','-w','stop')

    def test_committed_ledger_survives_process_loss(self):
        # Same guest SQL on an isolated throwaway database. Avoid the guest
        # sync-all operation on the host. This is not a physical outage.
        script=(Path(__file__).parent/'migration.sh').read_text().split("<<'PY'\n")[1].split('\nPY\n')[0]
        script=script.replace("'/work/.","'./.").replace("'/work'","'.'").replace('os.sync()', 'pass')
        self.assertNotIn('/work',script)
        with tempfile.TemporaryDirectory() as tmp:
            def invoke(mode):
                cmd=[sys.executable,'-IB','-c',script,mode]
                with sp.Popen(cmd,stdout=sp.PIPE,text=True,cwd=tmp) as proc:
                    try:
                        self.assertTrue(select.select([proc.stdout],[],[],10)[0])
                        label,digest=proc.stdout.readline().split()
                        if mode=='interrupt':
                            self.assertEqual(label,'CUT-INTERRUPT')
                            proc.kill()
                            self.assertEqual(proc.wait(5),-9)
                        else:
                            self.assertEqual(label,'CUT-LEDGER')
                            self.assertEqual(proc.wait(5),0)
                        return digest
                    finally:
                        if proc.poll() is None: proc.kill()
            pin=invoke('seed')
            for mode in ('interrupt','recover','migrate','verify'):
                self.assertEqual(invoke(mode),pin)

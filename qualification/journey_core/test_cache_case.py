"""Controlled provider contract: no real systemd, cache or container access."""
import json
import os
from pathlib import Path
import runpy
import tempfile
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import cache_case as cache
import cache_read


class Cache(unittest.TestCase):
    def test_cache_inspection_requires_live_supervisor_for_delegation(self):
        import provider_guard as guard
        with patch.object(cache_read.subprocess,'run') as query:
            with patch.dict(os.environ,P0_PROVIDER_WATCH='0'):
                cache_read.query('inspect')
                self.assertEqual(query.call_args.kwargs['timeout'],6)
            with patch.object(guard,'bound',return_value=None) as attached:
                cache_read.query('inspect');attached.assert_called_once_with(6)
                self.assertIsNone(query.call_args.kwargs['timeout'])
            with patch.object(guard,'bound',side_effect=RuntimeError('lost relay')),self.assertRaises(RuntimeError):
                cache_read.query('inspect')
            self.assertEqual(query.call_count,2)

    def test_only_named_disruptive_request(self):
        suite = runpy.run_path(str(HERE.parents[1]/'image/test-assurance-ovmf.py'))
        for journey, flag in [('provider.memcached',False),('provider.valkey',False),('integrated',True),(None,True)]:
            with self.assertRaisesRegex(RuntimeError,'disruptive'):
                suite['run'](None,None,None,journey=journey,disruptive=flag)
        with self.assertRaises(RuntimeError): suite['scoped']('provider.memcached','sso')
        self.assertEqual(suite['scoped']('provider.memcached','direct')[1],360)
        with self.assertRaises(RuntimeError): suite['scoped']('provider.valkey','sso')
        self.assertIn('--seafile-roster',suite['scoped']('provider.valkey','direct')[0])

    def test_restart_requires_second_credential_and_exact_contract(self):
        import fresh
        key = 'provider.memcached'
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            plan = directory/'plan'
            (directory/'p0-ca-disposable').write_bytes(b'fresh-v1')
            (directory/'p0-ca-disruptive').write_bytes(b'not-approved')
            selected = dict(id=key,client='provider',witnesses=['isolation','ephemeral-restart-contract'])
            def read(path):
                if path==plan: return plan.read_text().encode()
                if path.parent==directory: return path.read_text().encode()
                if str(path) in ['/run/p0-ca-first-boot','/var/lib/p0/site-id']: return b'fixture'
                self.fail('unexpected file')
            with (patch.object(fresh,'PLAN',plan),patch.object(fresh,'RUN',directory/'claimed-run'),
                  patch.object(Path,'glob',return_value=[]),patch.object(Path,'exists',return_value=False),
                  patch.object(Path,'read_bytes',read),patch.object(os,'getuid',return_value=0),
                  patch.dict(os.environ,CREDENTIALS_DIRECTORY=tmp),patch.object(sys,'argv',['fresh',key]),
                  patch.object(fresh.sp,'run'),patch.object(cache,'exercise') as exercise):
                grant = directory/'p0-ca-disruptive'
                durable = 'provider.valkey'
                grant.write_text(durable)
                plan.write_text(json.dumps({'functional':[selected]}))
                with self.assertRaises(PermissionError): fresh.run()
                with patch.object(sys,'argv',['fresh',durable]):
                    valkey = dict(id=durable,client='provider',witnesses=fresh.RESTARTS[durable])
                    for consumers in ([],[dict(id='seafile.share-revoke',client='web',auth='sso')]):
                        plan.write_text(json.dumps({'functional':[valkey,*consumers]}))
                        with self.assertRaises(PermissionError): fresh.run()
                grant.write_text(key)
                plan.write_text(json.dumps({'functional':[dict(selected,witnesses=['isolation'])]}))
                with self.assertRaises(PermissionError): fresh.run()
                exercise.assert_not_called()
                plan.write_text(json.dumps({'functional':[selected]}))
                self.assertEqual(fresh.run(),0)
                report = json.loads((fresh.RUN/'report.json').read_text())
                self.assertEqual(report['checks'],{key:'passed'})
                with self.assertRaises(FileExistsError): fresh.run()
                exercise.assert_called_once_with()

    def test_installed_replacement_pins_boot_container_and_window(self):
        import cache_restart as control
        import fresh
        import valkey_case
        plan=json.dumps({'units':[dict(name='p0v3-vm-test',readiness=['true'])]}).encode()
        ready=b'Id=p0v3-vm-test.service\nActiveState=active\nJob=\n'
        with patch.object(control.c,'PLAN') as source,patch.object(control.sp,'check_output') as status,patch.object(control.time,'sleep') as wait:
            source.read_bytes.return_value=plan;pin=control.c.digest(plan)
            status.side_effect=[ready.replace(b'=active',b'=activating')]*701+[ready]
            control.settled_consumers(pin);self.assertEqual(wait.call_count,701)
            self.assertTrue(all(c.args[0][:2]==['systemctl','show'] for c in status.call_args_list))
            queued=ready.replace(b'Job=',b'Job=13');wait.reset_mock()
            status.side_effect=[queued.replace(b'=active',b'=inactive'),queued,ready]
            control.settled_consumers(pin);self.assertEqual(wait.call_count,2)
            for invalid in (b'',ready+b'\n'+ready,ready.replace(b'active',b'failed'),ready.replace(b'test',b'other'),
                            ready.replace(b'=active',b'=inactive'),queued.replace(b'=active',b'=failed'),
                            queued.replace(b'13',b'00'),queued.replace(b'13',b'bad')):
                status.side_effect=[invalid]
                with self.assertRaises((RuntimeError,ValueError)):control.settled_consumers(pin)
            with self.assertRaises(PermissionError):control.settled_consumers('0'*64)
        from contextlib import nullcontext
        for key,operation in [('provider.memcached',cache),('provider.valkey',valkey_case)]:
            record={'journey':key};original='b'*64;replacement='c'*64
            grant=dict(binding=record,boot='boot',action='replace-once',until=1700,container=original)
            raw=json.dumps(grant).encode()
            with (patch.object(control,'current',return_value=original) as current,
                  patch.object(control.time,'time',return_value=1000) as clock,
                  patch.object(control.c,'BOOT') as boot,
                  patch.object(control.c,'verified_read',return_value=nullcontext(raw)),
                  patch.object(operation,'exercise') as exercise):
                boot.read_text.return_value='boot\n'
                self.assertEqual(control.admit(raw,key),record)
                for bad in (dict(until=1540),dict(until=1901),dict(action='repeat'),dict(boot='other'),
                            dict(container=replacement),dict(extra=1),dict(binding={'journey':'other'})):
                    with self.assertRaises(PermissionError):control.admit(json.dumps(dict(grant,**bad)),key)
                def replace(boundary):
                    boundary(original);current.return_value=replacement
                    return replacement
                exercise.side_effect=replace
                control.run(key,'challenge')
                with self.assertRaises(PermissionError):control.admit(raw,key)
                with self.assertRaises(PermissionError):control.run(key,'challenge')
                current.return_value=original;clock.return_value=1520
                with self.assertRaises(PermissionError):control.run(key,'challenge')
                clock.return_value=1000;exercise.side_effect=None;exercise.return_value=original
                with self.assertRaises(PermissionError):control.run(key,'challenge')

    def test_isolation(self):
        cid = b'a'*64
        net = b'{"p0v3-vm-net-memcached-private":{},"p0v3-vm-net-sogo-cache":{}}'
        with patch.object(Path,'is_file',return_value=True):
            for networks,port,internal in [(net,b'published',b'true\n'),(b'{}',b'',b'true\n'),(net,b'',b'false\n')]:
                with patch.object(cache_read,'query',side_effect=[cid+b' '+networks,port,internal]),self.assertRaises(RuntimeError):
                    cache.isolated()
            with patch.object(cache_read,'query',side_effect=[cid+b' '+net,b'',b'true\n',b'true\n']):
                self.assertEqual(cache.isolated(),cid.decode())

    def test_restore_requires_actual_records_and_cross_database_rejection(self):
        import hashlib
        from subprocess import CompletedProcess
        import postgres_restore as pg
        plan=json.dumps(dict(functional=[dict(id=pg.PROVIDER,client='provider',witnesses=pg.CHECKS)])).encode()
        report=dict(planSha256=hashlib.sha256(plan).hexdigest(),checks=dict.fromkeys(
            ['availability.p0v3-vm-postgres','availability.p0v3-vm-keycloak','postgres.temp-transaction'],'passed'))
        records=b'12456789-1234-1234-1234-1234567890ab|12456789-1234-1234-1234-1234567890ac\n'
        denied=b'psql: error: FATAL:  no pg_hba.conf entry for host "127.0.0.1", user "keycloak", database "postgres", SSL encryption\n'
        with patch.object(pg.subprocess,'run') as call:
            with self.assertRaises(RuntimeError):pg.fingerprint(plan,dict(report,planSha256='wrong'))
            call.assert_not_called()
            for raw in [b'',records+records,b'unknown\n']:
                call.return_value=CompletedProcess([],0,raw,b'')
                with self.assertRaises(RuntimeError):pg.fingerprint(plan,report)
            for code,out,err in [(0,b'1\n',b''),(2,b'',b'no password supplied'),(2,b'',denied.replace(b'keycloak',b'other'))]:
                call.side_effect=[CompletedProcess([],0,records,b''),CompletedProcess([],code,out,err)]
                with self.assertRaises(RuntimeError):pg.fingerprint(plan,report)
            call.side_effect=[CompletedProcess([],0,records,b''),CompletedProcess([],2,b'',denied)]
            self.assertEqual(pg.fingerprint(plan,report),hashlib.sha256(records).hexdigest())
            self.assertIn('keycloak',call.call_args.args[0])
            self.assertIn('host=127.0.0.1 dbname=postgres sslmode=require connect_timeout=4',call.call_args.args[0])

    def test_valkey_restart_requires_acl_fifo_and_durable_data(self):
        sys.path.insert(0,str(HERE.parent/'full_stack'))
        import valkey_case as durable
        nonce = 'd'*32
        answers = ['PONG','NOPERM key','0','OK','2','1','first','1',nonce,
                   'PONG','NOPERM key',nonce,'1',nonce,'0','1','0']
        with patch.object(durable.secrets,'token_hex',return_value=nonce):
            for index in [*range(len(answers)),None]:
                replies = [(value+'\n').encode() for value in answers]
                if index is not None: replies[index] = b'\n'
                with (self.subTest(index=index),patch.object(durable,'current',side_effect=['old','new']),
                      patch.object(durable,'call') as restart,patch.object(durable,'exchange',side_effect=replies) as calls):
                    if index is not None:
                        with self.assertRaises(RuntimeError): durable.exercise()
                        self.assertEqual(calls.call_count,index+1)
                    else:
                        durable.exercise()
                        restart.assert_called_once_with('systemctl','restart','p0v3-vm-valkey.service')
                        self.assertEqual([c.args[0] for c in calls.call_args_list],['old']*9+['new']*8)
                        for c in calls.call_args_list:
                            if c.args[1] not in ('PING','GET'):
                                self.assertTrue(c.args[2].startswith('app:seafile:p0-ca:'+nonce))
                    self.assertLessEqual(restart.call_count,1)

    def test_absence_alone_is_not_success(self):
        token = 'a'*32
        before = f'VALUE p0-ca-{token} 0 32\r\n{token}\r\nEND\r\n'.encode()
        answers = [b'STORED\r\n',before,b'',b'END\r\n',b'STORED\r\n',b'DELETED\r\n']
        with patch.object(cache.secrets,'token_hex',return_value=token):
            for index in (0,1,3,4,5):
                bad = answers.copy()
                bad[index] = before if index==3 else b'ERROR\r\n'
                with (patch.object(cache,'isolated',side_effect=['old','new']),
                      patch.object(cache,'call',side_effect=bad),self.assertRaises(RuntimeError)):
                    cache.exercise()
            with (patch.object(cache,'isolated',return_value='old'),
                  patch.object(cache,'call',side_effect=answers),self.assertRaises(RuntimeError)):
                cache.exercise()
            with (patch.object(cache,'isolated',side_effect=['old','new']),
                  patch.object(cache,'call',side_effect=answers) as call):
                cache.exercise()
                self.assertEqual(call.call_count,6)
                self.assertEqual(call.call_args_list[2].args,('systemctl','restart','p0v3-vm-memcached.service'))

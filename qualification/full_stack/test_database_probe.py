from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import database_probe as probe
from shared_vm import observer, stopped_site


class Bindings(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_wrapped_in_checked_guest_before_case_handoffs(self):
        for mode in ['sso', 'direct', 'installed-sso']:
            script = self.root/mode
            observer(script, {}, domain_direct=mode=='direct', installed_sso=mode=='installed-sso')
            subprocess.run(['bash', '-n', script], check=True)
            text = script.read_text()
            self.assertLess(text.index('python3 -IB - '+mode+' >&3'), text.index('FULL-SITE '))
            self.assertIn("'END_PUBLIC_DATABASE_PROBE' || exit 1", text)
            self.assertNotIn('def prelogin(', text)
            self.assertEqual('! -L /run/p0-ca-first-boot' in text,mode=='installed-sso')
        for flag in ('owner_empty','domain_direct','external_fixtures'):
            with self.assertRaises(ValueError):observer(self.root/'bad',{},installed_sso=True,**{flag:True})
        with patch.object(probe,'witness',return_value=True), patch.object(probe,'recorder_return',return_value=True), \
             patch.object(probe,'corpus_search',return_value=True), patch.object(probe,'office',return_value=False) as office:
            self.assertEqual(probe.probe('installed-sso',self.root),'office')
            office.assert_called_once_with(self.root,returning=True,commissioning=True)
            office.reset_mock()
            self.assertEqual(probe.probe('sso',self.root),'office')
            office.assert_called_once_with(self.root)

    def test_empty_operator_corpus_is_explicit_and_does_not_change_grant_checks(self):
        lab = probe.admission_sql('corpus')
        owner = probe.admission_sql('corpus', empty_corpus=True)
        self.assertIn('count(*)=15 FROM documents', lab)
        self.assertEqual(lab.replace('count(*)=15 FROM documents', 'count(*)=0 FROM documents'), owner)
        with self.assertRaises(ValueError):
            probe.admission_sql('rss', empty_corpus=True)
        with self.assertRaises(ValueError):
            probe.admission_sql('corpus', empty_corpus='yes')

    def test_owner_observation_is_claim_bound_and_never_dispatches_cases(self):
        script = self.root/'owner'
        observer(script, {}, owner_empty=True)
        subprocess.run(['bash', '-n', script], check=True)
        text = script.read_text()
        check = text.index('python3 -IB - owner-empty >&3')
        self.assertLess(text.index('site-commission profile'), check)
        self.assertLess(text.index('== operator-only-sso-v1 ]] || exit 1'), check)
        witness = text.index('refused = prelogin(postgres,')
        self.assertLess(check, witness)
        self.assertLess(witness, text.index('FULL-SITE '))
        code = text.split("<<'END_PUBLIC_DATABASE_PROBE' || exit 1\n")[1].split('\nEND_PUBLIC_DATABASE_PROBE\n')[0]
        compile(code, 'owner-database-observer', 'exec')
        self.assertNotIn('P0_FULL_CLAIMS=', text)
        self.assertNotIn('full-stack-sso-roster', text)
        for flags in ({'domain_direct':True}, {'operators':True}, {'media':True}, {'terminal':True}):
            with self.assertRaises(ValueError): observer(script, {}, owner_empty=True, **flags)
        with self.assertRaises(ValueError): observer(script, {'case':'suite'}, owner_empty=True)
        with self.assertRaises(ValueError): observer(script, {}, owner_empty='yes')

    def test_owner_database_checks_change_only_corpus_and_never_retry(self):
        with patch.object(probe, 'postgres', return_value=True) as sql, \
             patch.object(probe, 'recorder_return', return_value=True), \
             patch.object(probe, 'corpus_search', return_value=True) as search, \
             patch.object(probe, 'valkey', return_value=True), patch.object(probe, 'office', return_value=True):
            for mode in ('owner-empty','sso'):
                sql.reset_mock(); search.reset_mock()
                self.assertIsNone(probe.probe(mode, self.root))
                self.assertEqual([c.args for c in sql.call_args_list], [(name, probe.admission_sql(
                    name, empty_corpus=mode=='owner-empty' and name=='corpus')) for name in probe.DATABASES])
                search.assert_called_once_with(empty=mode=='owner-empty')
            sql.reset_mock(); search.reset_mock()
            sql.side_effect=lambda name, _: name!='corpus'
            self.assertEqual(probe.probe('owner-empty', self.root), 'corpus')
            self.assertEqual(sum(c.args[0]=='corpus' for c in sql.call_args_list),1)
            search.assert_not_called()

    def test_workplace_probes_only_integrated_roles_and_stops_on_first_refusal(self):
        from unittest.mock import call
        with patch.object(probe, 'witness', return_value=True) as role, \
             patch.object(probe, 'recorder_return', return_value=True) as recorder, \
             patch.object(probe, 'corpus_search') as corpus, patch.object(probe, 'valkey', return_value=True) as cache, \
             patch.object(probe, 'office', return_value=True) as office:
            self.assertIsNone(probe.probe('workplace', self.root))
            self.assertEqual(role.call_args_list, [call(name,self.root) for name in ('donetick','grafana','recorder','jupyterhub')])
            recorder.assert_called_once_with()
            office.assert_called_once_with(self.root)
            cache.assert_called_once_with(self.root)
            corpus.assert_not_called()
            role.reset_mock()
            recorder.return_value=False
            self.assertEqual(probe.probe('workplace', self.root), 'recorder')
            self.assertEqual(role.call_count, 3)
            office.assert_called_once()
            cache.assert_called_once()
            with self.assertRaises(KeyError):probe.probe('unknown',self.root)

    def test_workplace_observer_checks_before_handoff_and_fits_with_policy(self):
        from disposable_vm import diagnostics, embed_database_probe, workplace_case_inputs
        from elastic_memory import guest_args
        root = Path(__file__).resolve().parents[2]
        template = (root/'qualification/journey_core/guest.sh').read_text()
        script = self.root/'workplace-observer'
        text = embed_database_probe(template)
        script.write_text(text)
        subprocess.run(['bash', '-n', script], check=True)
        check = text.index("python3 -IB - workplace >&3 2>/dev/null <<'END_PUBLIC_DATABASE_PROBE' || exit 1")
        self.assertEqual(text.split("<<'END_PUBLIC_DATABASE_PROBE' || exit 1\n")[1].split('\nEND_PUBLIC_DATABASE_PROBE\n')[0],
                         Path(probe.__file__).read_text())
        for bad in (text,template+template,template.replace('raise SystemExit(1)', 'pass')):
            with self.assertRaisesRegex(ValueError,'framing'):embed_database_probe(bad)
        for bad in ('', 'failure = probe(\nEND_PUBLIC_DATABASE_PROBE'):
            with patch.object(Path,'read_text',return_value=bad), self.assertRaisesRegex(ValueError,'framing'):
                embed_database_probe(template)
        self.assertLess(text.index('if [[ -c /dev/virtio-ports/net.p0.workplace-cases ]]; then'), check)
        self.assertLess(check, text.index("printf 'P0-WORKPLACE-DATABASES"))
        self.assertLess(text.index("printf 'P0-WORKPLACE-DATABASES"), text.index("printf 'ITEM %s '"))
        helpers = workplace_case_inputs()
        self.assertNotIn('p0-workplace-database', helpers)
        helpers.update({'p0-workplace-peer': b'link-v1\n',
                        'p0-search-grants': (root/'workplace/tests/search_grants.py').read_bytes()})
        args = diagnostics('searxng',script,5400,independent=True,observer_uart=True,
                           public_credentials=helpers,import_credentials=(*helpers,'p0-commission-v1'))
        size = sum(len(v.encode())+1 for v in args+guest_args(10) if v.startswith('type=11,'))
        self.assertLessEqual(size+4096,65525)

    def test_clean_stopped_inventory_and_unexpected_signature_refusal(self):
        import os
        import sqlite3
        source = self.root/'source'
        volumes = source/'volumes'
        volumes.mkdir(parents=True)
        timeline = Mock()
        # FULLSSO13 allocates a separate notebook worker. A submitted kernel
        # cell and a saved notebook create two private files in that home.
        expected = {'private-ipython-history':1, 'private-notebook-signatures':1, 'jellyfin-library':1}
        for name in ('notelab/.ipython/profile_default/history.sqlite',
                     'notelab/.local/share/jupyter/nbsignatures.db', 'jellyfin-config/data/jellyfin.db'):
            file=volumes/name
            file.parent.mkdir(parents=True)
            db=sqlite3.connect(file)
            db.execute('CREATE TABLE example (id integer)')
            db.close()
        for unexpected in (False, True):
            disk = self.root/str(unexpected)
            with disk.open('xb') as stream:
                stream.truncate(32*1024**2)
            os.chmod(disk,0o600)
            if unexpected:
                db=sqlite3.connect(volumes/'renamed')
                db.execute('CREATE TABLE example (id integer)')
                db.close()
            subprocess.run(['/usr/sbin/mke2fs','-q','-t','ext4','-L','P0SITE','-d',source,disk],check=True)
            if unexpected:
                with self.assertRaisesRegex(ValueError,'unreviewed'):
                    stopped_site(disk,timeline,audit=True)
            else:
                stopped_site(disk,timeline,audit=True)
                with self.assertRaisesRegex(ValueError,'unexpected direct'):
                    stopped_site(disk,timeline,audit=True,direct=True)
            timeline.event.assert_called_with('application-sqlite-inventory',regularFilesAtLeast100Bytes=3+int(unexpected),
                                              signatures={**expected,'unreviewed':1} if unexpected else expected)

    def test_stopped_checks_require_one_original_disk_and_profile_specific_inventory(self):
        import shutil
        source = self.root/'source'
        (source/'volumes').mkdir(parents=True)
        disk = self.root/'site.raw'
        with disk.open('xb') as stream:stream.truncate(32*1024**2)
        disk.chmod(0o600)
        subprocess.run(['/usr/sbin/mke2fs','-q','-t','ext4','-L','P0SITE','-d',source,disk],check=True)
        self.assertEqual(stopped_site(disk,audit=True,direct=True)['signatures'],{})
        with self.assertRaisesRegex(ValueError,'missing Jellyfin'):
            stopped_site(disk,audit=True)
        # Equal bytes under a replaced name cannot connect a filesystem
        # witness for one inode to an inventory for another.
        twin = self.root/'twin.raw'
        shutil.copyfile(disk,twin)
        twin.chmod(0o600)
        timeline=Mock()
        timeline.event.side_effect=lambda event: twin.replace(disk)
        with self.assertRaisesRegex(ValueError,'inventory changed'):
            stopped_site(disk,timeline,audit=True,direct=True)
        timeline.event.assert_called_once_with('site-disk-clean')

    def test_split_roles_require_disabled_migrator_and_runtime_isolation(self):
        import runpy
        installed=runpy.run_path(str(Path(__file__).resolve().parents[2]/'image/guest/ca-database.py'))
        self.assertEqual(set(installed['SPLIT_ROLES']),{'forgejo','planka','keycloak','mastodon','firefly','wikijs'})
        with patch.object(probe.subprocess,'run') as run:
            for name,(runtime,migration,schema) in installed['SPLIT_ROLES'].items():
                run.return_value.stdout=b't\n'
                self.assertTrue(installed['check'](name,None))
                self.assertEqual(run.call_args.args[0][-1],name)
                sql=run.call_args.kwargs['input'].decode()
                for text in ('BEGIN READ ONLY;', 'ROLLBACK;', 'NOT m.rolcanlogin', 'r.rolcanlogin',
                             'pg_stat_ssl', 's.ssl IS NOT TRUE', 'pg_auth_members', 'c.relowner=m.oid',
                             'NOT has_database_privilege', 'NOT has_schema_privilege', 'has_table_privilege',
                             f"ns.nspname='{schema}'",f"r.rolname='{runtime}'",f"m.rolname='{migration}'"):
                    self.assertIn(text,sql)
                for output in (b'f\n',b'',b't\nt\n'):
                    run.return_value.stdout=output
                    self.assertFalse(installed['check'](name,None))
            run.reset_mock()
            with self.assertRaises(KeyError):installed['split_role']('other')
            run.assert_not_called()

    def test_postgres_read_only_not_just_an_active_endpoint(self):
        self.assertEqual(len(probe.DATABASES), 7)
        with patch.object(probe.subprocess, 'run') as run:
            run.return_value.stdout = b't\n'
            for name, (table, old) in probe.DATABASES.items():
                self.assertTrue(probe.witness(name, self.root))
                self.assertEqual(run.call_args.args[0][-1], name)
                sql = run.call_args.kwargs['input'].decode()
                self.assertTrue(sql.startswith('BEGIN READ ONLY;'))
                self.assertIn('pg_stat_ssl', sql)
                self.assertIn('pg_auth_members', sql)
                for setting in ('fsync','full_page_writes','synchronous_commit'):
                    self.assertIn(f"current_setting('{setting}')='on'", sql)
                self.assertIn('pg_db_role_setting', sql)
                self.assertIn('relpersistence', sql)
                self.assertIn('NOT rolbypassrls', sql)
                self.assertIn('NOT has_database_privilege', sql)
                self.assertIn('public.'+table, sql)
                if name in ('corpus', 'rss'):
                    self.assertIn('has_column_privilege', sql)
                    self.assertIn("has_schema_privilege(rolname,'public','CREATE')=false", sql)
                else:
                    self.assertIn("has_schema_privilege(rolname,'public','CREATE')=true", sql)
                self.assertTrue(sql.endswith('ROLLBACK;'))
                path = self.root/old
                path.parent.mkdir(exist_ok=True)
                path.symlink_to('missing')
                self.assertFalse(probe.witness(name, self.root))
                path.unlink()
            run.return_value.stdout = b'f\n'
            self.assertFalse(probe.witness('rss', self.root))

    def test_populated_corpus_requires_real_engine_result(self):
        with patch.object(probe.subprocess,'run') as run:
            run.return_value.returncode=0
            self.assertTrue(probe.corpus_search())
            self.assertIn('p0v3-vm-searxng',run.call_args.args[0])
            code=run.call_args.kwargs['input']
        hit=dict(engine='private corpus',title='Alpine botany',url='https://example.invalid/fixture/alpine')
        import json
        for rows in ([hit],[],[hit,hit],[hit|{'engine':'other'}]):
            with patch('http.client.HTTPConnection') as connect:
                reply=connect.return_value.getresponse.return_value
                reply.status=200
                reply.read.return_value=json.dumps(dict(results=rows)).encode()
                if rows==[hit]:exec(code,{})
                else:
                    with self.assertRaises((ValueError,AssertionError)):exec(code,{})
                connect.return_value.request.assert_called_once()
                connect.return_value.close.assert_called_once()

    def test_empty_search_rejects_results_and_reported_engine_failure(self):
        import json
        with patch.object(probe.subprocess,'run') as run:
            run.return_value.returncode=0
            self.assertTrue(probe.corpus_search(empty=True))
            code=run.call_args.kwargs['input']
            with self.assertRaises(ValueError): probe.corpus_search(empty='yes')
        for rows, errors in (([],[]),([{}],[]),([],['private corpus'])):
            with patch('http.client.HTTPConnection') as connect:
                reply=connect.return_value.getresponse.return_value
                reply.status=200
                reply.read.return_value=json.dumps(dict(results=rows,unresponsive_engines=errors)).encode()
                if not rows and not errors: exec(code,{})
                else:
                    with self.assertRaises(AssertionError): exec(code,{})
                connect.return_value.request.assert_called_once()
                connect.return_value.close.assert_called_once()

    def test_recorder_runs_only_read_only_return_admission_in_application(self):
        with patch.object(probe.subprocess, 'run') as run:
            run.return_value.returncode = 1
            self.assertFalse(probe.recorder_return())
            run.return_value.returncode = 0
            self.assertTrue(probe.recorder_return())
            args = run.call_args.args[0]
            self.assertIn('p0v3-vm-homeassistant', args)
            self.assertIn('1000:1000', args)
            self.assertTrue(run.call_args.kwargs['capture_output'])
            admission = Mock()
            with patch('runpy.run_path', return_value={'verify': admission}) as script:
                exec(run.call_args.kwargs['input'], {})
            script.assert_called_once_with('/run/secrets/recovery-guard.py')
            admission.assert_called_once_with(Path('/config'), 'return')

    def test_shared_store_has_reviewed_command_mounted_policy_and_append_log(self):
        directory = self.root/'valkey/appendonlydir'
        directory.mkdir(parents=True)
        (directory/'appendonly.aof.manifest').write_text('file appendonly.aof.1.incr.aof seq 1 type i\n')
        log = directory/'appendonly.aof.1.incr.aof'
        log.touch()
        command = b'/usr/local/bin/valkey-server /etc/valkey/valkey.conf\n'
        policy = (b'bind 0.0.0.0\nprotected-mode yes\nport 6379\ndir /data\nappendonly yes\n'
                  b'appendfsync always\nno-appendfsync-on-rewrite no\naof-load-truncated no\n'
                  b'aclfile /etc/valkey/users.acl\n')
        def verify(cmd, config):
            with patch.object(probe.subprocess, 'run', side_effect=[Mock(stdout=cmd), Mock(stdout=config)]) as run:
                result = probe.valkey(self.root)
                self.assertNotIn('valkey-cli', str(run.call_args_list))
                return result
        self.assertTrue(verify(command, policy))
        self.assertFalse(verify(command.rstrip()+b' --appendonly no\n', policy))
        self.assertFalse(verify(command, policy.replace(b'always', b'everysec')))
        self.assertFalse(verify(command, policy+b'aof-load-truncated yes\n'))
        log.unlink()
        self.assertFalse(verify(command, policy))

    def test_office_uses_application_connection_and_checks_tls(self):
        with patch.object(probe.subprocess, 'run') as run:
            run.return_value.returncode = 0
            self.assertTrue(probe.office(self.root))
            sql = run.call_args.kwargs['input']
            self.assertIn(b'CallbackLedger', sql)
            self.assertIn(b'Ssl_cipher', sql)
            self.assertIn(b'START TRANSACTION READ ONLY', sql)
            self.assertIn(b'innodb_flush_log_at_trx_commit', sql)
            self.assertIn(b'InnoDB', sql)
            self.assertIn(b'assert cur.fetchone()==(0,)',sql)
            with self.assertRaises(ValueError):probe.office(self.root,commissioning=True)
            self.assertTrue(probe.office(self.root,returning=True,commissioning=True))
            returning = run.call_args.kwargs['input']
            compile(returning,'office','exec')
            self.assertIn(b'mysql.global_priv',returning)
            import sqlite3, re, textwrap
            from contextlib import closing
            with closing(sqlite3.connect(':memory:')) as db:
                db.create_function('regexp',2,lambda pattern,key:bool(re.fullmatch(pattern,key)))
                db.execute('CREATE TABLE p0_office_callbacks(operation_key TEXT, expires INTEGER, state TEXT)')
                check = textwrap.dedent(returning.decode().split("database=='seahub_db'\n")[1].split('    from pymysql')[0]).replace('REGEXP BINARY','REGEXP')
                key='office-callback-v2:'+'a'*64
                exec(check,{'cur':db.cursor()})
                db.execute('INSERT INTO p0_office_callbacks VALUES(?,?,?)',(key,1,'done'))
                exec(check,{'cur':db.cursor()})
                for row in [(key,1,'pending'),(key,0,'done'),(key.upper(),1,'done'),(key[:-1],1,'done')]:
                    db.execute('INSERT INTO p0_office_callbacks VALUES(?,?,?)',row)
                    with self.assertRaises(AssertionError):exec(check,{'cur':db.cursor()})
                    db.execute('DELETE FROM p0_office_callbacks WHERE rowid=2')
            run.return_value.returncode = 1
            self.assertFalse(probe.office(self.root))

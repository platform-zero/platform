#!/usr/bin/python3 -IB
"""Exercise the reviewed bootstrap SQL and disposable runtime checks on PostgreSQL 17.

Use a rendered full bundle, the pinned PostgreSQL tools, no network and a
non-root user. Never accept an existing cluster, credential or endpoint.
"""
import hashlib
import os
from pathlib import Path
import runpy
import secrets
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
policy = runpy.run_path(str(ROOT/'image/check-databases.py'))
probe = runpy.run_path(str(ROOT/'qualification/full_stack/database_probe.py'))


def owner_identities(query, catalog):
    """Small, synthetic relation controls, not evidence from a running Hub or Mastodon."""
    import json
    owner = runpy.run_path(str(ROOT/'qualification/full_stack/owner_prelogin.py'))
    subject = '01020304-0102-4123-8123-010203040506'
    social = owner['social_sql'](subject, catalog)
    bots = [item['account'] for item in json.loads(catalog)]
    rows = ','.join(f"({i},'{name}',CASE WHEN {i}>2 THEN 'Service' END,true,false,false)"
                    for i, name in enumerate(['p0operator', 'rss_observer', *bots], 1))
    # The newly created cluster's maintenance database is independent of the seven app bootstraps.
    def execute(body):
        return query('postgres', body.encode())
    execute(f"""CREATE TABLE accounts(id integer primary key, username text, actor_type varchar,
                 locked boolean, discoverable boolean, indexable boolean, domain text);
             CREATE TABLE identities(user_id integer, provider text, uid text);
             CREATE TABLE statuses(id integer);
             CREATE TABLE users(id integer primary key, account_id integer);
             INSERT INTO accounts(id, username, actor_type, locked, discoverable, indexable) VALUES {rows};
             INSERT INTO users SELECT id,id FROM accounts;
             INSERT INTO identities VALUES (1,'openid_connect','{subject}');""")
    def controls(statement, changes):
        assert execute(f'BEGIN READ ONLY; {statement}; ROLLBACK;') == b't\n'
        for change in changes:
            assert execute(f'BEGIN; {change}; {statement}; ROLLBACK;') == b'f\n', change
        assert execute(f'BEGIN READ ONLY; {statement}; ROLLBACK;') == b't\n'
    controls(social, ["UPDATE accounts SET username='rss_impostor' WHERE id=3",
                      "UPDATE accounts SET username='labowner' WHERE id=1",
                      "UPDATE accounts SET actor_type='Service' WHERE id=2",
                      "UPDATE accounts SET actor_type='Application' WHERE id=1",
                      "UPDATE accounts SET actor_type='Group' WHERE id=2",
                      "UPDATE accounts SET actor_type='Person' WHERE id=4",
                      "UPDATE accounts SET actor_type='Application' WHERE id=5",
                      "UPDATE accounts SET actor_type=NULL WHERE id=4",
                      "UPDATE accounts SET locked=false WHERE id=5", "UPDATE accounts SET domain='remote' WHERE id=6",
                      "UPDATE identities SET uid='wrong'", "UPDATE identities SET user_id=2",
                      'INSERT INTO identities SELECT * FROM identities', 'INSERT INTO users VALUES (50,50)',
                      'INSERT INTO statuses VALUES (1)', 'DELETE FROM users WHERE id=49'])
    assert execute(f"BEGIN; UPDATE accounts SET actor_type='Person' WHERE id IN (1,2); {social}; ROLLBACK;")==b't\n'
    print('operator social: only original owner + 47 catalog bots + observer; mutations refused')
    execute("""DROP TABLE users;
             CREATE TABLE users(name text, admin boolean, last_activity timestamp);
             CREATE TABLE spawners(server_id integer);
             INSERT INTO users VALUES ('p0-notebook-owner',false,NULL);""")
    controls(owner['HUB_SQL'], ['DELETE FROM users', "UPDATE users SET name='alice'",
                                'UPDATE users SET admin=true', 'UPDATE users SET last_activity=now()',
                                'INSERT INTO users SELECT * FROM users', 'INSERT INTO spawners VALUES (1)'])
    print('operator hub: only assigned, inactive non-admin; mutations refused')


def check(bundle, *, operator_sql=None):
    if os.geteuid() == 0 or not sys.flags.isolated or sys.flags.optimize:
        raise ValueError('use an unprivileged isolated interpreter with checks enabled')
    policy['check'](bundle)
    sql = {}
    for name, pin in policy['BOOTSTRAP_SQL'].items():
        raw = (bundle/'site-templates'/(name+'-db-setup.sql')).read_bytes()
        if hashlib.sha256(raw).hexdigest() != pin:
            raise ValueError('not the reviewed full database scripts')
        sql[name] = raw
    assert set(sql) == probe['DATABASES'].keys()
    if operator_sql is not None:
        # Never execute supplied SQL just because it came with a matching manifest.
        raw = operator_sql.read_bytes()
        if hashlib.sha256(raw).hexdigest() != '978f511aba7db9fa527206aedd606fc7f3f1069264209b1368ea95ac108ddb49':
            raise ValueError('not the reviewed empty corpus bootstrap')
        sql['corpus'] = raw
    with tempfile.TemporaryDirectory(dir='/tmp', prefix='p0-pg-check-') as tmp:
        env = dict(PATH=os.environ['PATH'], HOME=tmp, LC_ALL='C', LD_LIBRARY_PATH=os.environ.get('LD_LIBRARY_PATH',''))
        def command(*args, body=None, password=False):
            options = dict(env, P0_DB_PASSWORD=secrets.token_hex(32)) if password else env
            result = sp.run(args, input=body, cwd=tmp, env=options, capture_output=True, timeout=90)
            if result.returncode:
                raise RuntimeError('isolated database command failed: '+args[0])
            return result.stdout
        def query(db, body, *, password=False):
            return command('psql','-XqAt','-h',tmp,'-v','ON_ERROR_STOP=1','-U','postgres','-d',db,
                           body=body, password=password)
        assert command('initdb','--version').startswith(b'initdb (PostgreSQL) 17.')
        command('initdb','-U','postgres','-D','data','--locale=C','-E','UTF8','--auth-local=trust','--auth-host=reject')
        command('pg_ctl','-D','data','-l','postgres.log','-o',f"-k {tmp} -c listen_addresses=''",'-w','start')
        try:
            if operator_sql is not None:
                owner_identities(query, (bundle/'site-templates/rss-accounts.json').read_bytes())
            for db, body in sql.items():
                query('postgres', body, password=True)
                table, _ = probe['DATABASES'][db]
                if db == 'rss':
                    query(db, b"SET ROLE rss; INSERT INTO custody VALUES(1, 'synthetic');")
                elif db != 'corpus':
                    query(db, f'SET ROLE {db}; CREATE TABLE public.{table}(id integer);'.encode())
                empty = db == 'corpus' and operator_sql is not None
                assertion = probe['admission_sql'](db, empty_corpus=empty)
                if db == 'corpus':
                    other = probe['admission_sql'](db, empty_corpus=not empty)
                    assert query(db, ('BEGIN READ ONLY; '+other+'; ROLLBACK;').encode()) == b'f\n'
                    print('corpus:', 'operator empty' if empty else 'lab seeded', 'opposite profile refused')
                def observe():
                    return query(db, ('BEGIN READ ONLY; '+assertion+'; ROLLBACK;').encode())
                assert observe() == b't\n', db
                # An added permission, not an unrelated SQL error, must change
                # this same read-only witness from true to false. Roll back each.
                changes = [f'GRANT pg_read_all_data TO {db}', f'ALTER ROLE {db} BYPASSRLS',
                           f'GRANT CREATE ON DATABASE {db} TO {db}']
                if db in ('rss','corpus'):
                    changes += [f'GRANT CREATE ON SCHEMA public TO {db}', f'GRANT TEMP ON DATABASE {db} TO {db}']
                if db == 'corpus':
                    changes += ['GRANT INSERT(title) ON documents TO corpus', 'GRANT UPDATE(url) ON documents TO corpus',
                                'GRANT TRUNCATE ON documents TO corpus']
                if db == 'rss':
                    changes += ['GRANT UPDATE(item) ON delivery TO rss', 'GRANT DELETE ON seen TO rss',
                                'REVOKE UPDATE(remote_id) ON delivery FROM rss', 'REVOKE INSERT ON baseline FROM rss']
                # The observer connects as postgres, so reading its own settings
                # alone would miss application-specific login defaults.
                unsafe = ['SET LOCAL synchronous_commit=off', f'ALTER ROLE {db} SET synchronous_commit=off',
                          f'ALTER ROLE {db} IN DATABASE {db} SET synchronous_commit=off',
                          f'ALTER DATABASE {db} SET synchronous_commit=off',
                          f'ALTER TABLE public.{table} SET UNLOGGED']
                if db == 'rss':
                    unsafe += [f'ALTER TABLE public.{name} SET UNLOGGED' for name in ('baseline','seen','delivery')]
                for change in changes + unsafe:
                    result = query(db, f'BEGIN; {change}; {assertion}; ROLLBACK;'.encode())
                    assert result == b'f\n', (db, change)
                assert observe() == b't\n', db
                print(db, 'bootstrap and admission verified;', len(changes), 'privilege changes refused;',
                      len(unsafe), 'unsafe durability changes refused')
        finally:
            command('pg_ctl','-D','data','-m','fast','-w','stop')


if __name__ == '__main__':
    os.umask(0o077)
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    parser.add_argument('--operator-sql', type=Path, help='check the projected owner corpus instead of the lab seed')
    check(**vars(parser.parse_args()))

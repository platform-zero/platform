"""Read-only, disposable Services witness. Never forward DB or container output."""
from pathlib import Path
import subprocess
import sys

# Database names, native application tables, forbidden old file locations.
DATABASES = {
    'donetick': ('chore_histories', 'donetick-data/donetick.db'),
    'grafana': ('resource', 'grafana/grafana.db'),
    'recorder': ('schema_changes', 'homeassistant-config/home-assistant_v2.db'),
    'jupyterhub': ('users', 'hub/hub.sqlite'),
    'crowdsec': ('machines', 'crowdsec-data/crowdsec.db'),
    'corpus': ('documents', 'corpus/documents.db'),
    'rss': ('custody', 'mastodon-rss-state/state.sqlite3'),
}


def postgres(name, sql):
    result = subprocess.run(['podman', 'exec', '-i', '--user', '999', 'p0v3-vm-postgres', 'psql',
                             '-XqAt', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', name],
                            input=('BEGIN READ ONLY; SET LOCAL statement_timeout=5000; '+sql+'; ROLLBACK;').encode(),
                            capture_output=True, timeout=12, check=True)
    return result.stdout == b't\n'


def witness(name, volumes, *, empty_corpus=False):
    _, old = DATABASES[name]
    if (volumes/old).exists() or (volumes/old).is_symlink():
        return False
    return postgres(name, admission_sql(name, empty_corpus=empty_corpus))


def admission_sql(name, *, empty_corpus=False):
    # Only the explicitly selected, fresh owner profile has an empty corpus.
    # A failed lab seed is never a valid substitute for the 15-document fixture.
    if type(empty_corpus) is not bool or (empty_corpus and name != 'corpus'):
        raise ValueError('invalid corpus profile')
    table, _ = DATABASES[name]
    # A connection may have gone idle or closed. Check all present client
    # sessions, not the local Unix socket used by this disposable observer.
    migrate = 'false' if name in ('corpus', 'rss') else 'true'
    assertion = f"""SELECT NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication
        AND NOT pg_is_in_recovery() AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on'
        AND current_setting('synchronous_commit')='on'
        AND NOT EXISTS (SELECT FROM pg_db_role_setting,unnest(setconfig) x
            WHERE setrole IN (0,pg_roles.oid) AND setdatabase IN (0,(SELECT oid FROM pg_database WHERE datname=current_database()))
              AND split_part(x,'=',1)='synchronous_commit')
        AND (SELECT relpersistence='p' FROM pg_class WHERE oid='public.{table}'::regclass)
        AND NOT rolbypassrls AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=pg_roles.oid)
        AND rolcanlogin AND has_database_privilege(rolname,current_database(),'CONNECT')
        AND NOT has_database_privilege(rolname,current_database(),'CREATE')
        AND has_database_privilege(rolname,current_database(),'TEMP')={migrate}
        AND has_schema_privilege(rolname,'public','USAGE') AND has_schema_privilege(rolname,'public','CREATE')={migrate}
        AND has_table_privilege(rolname, 'public.{table}', 'SELECT')
        AND NOT EXISTS (SELECT FROM pg_stat_activity a LEFT JOIN pg_stat_ssl s USING(pid)
            WHERE a.usename='{name}' AND (a.datname IS DISTINCT FROM '{name}' OR s.ssl IS NOT TRUE))"""
    if name in ('corpus', 'rss'):
        # Table-level checks alone miss extra column grants. Only the outbox
        # acknowledgement column can be updated; corpus is read-only.
        tables = ['documents'] if name == 'corpus' else ['custody','baseline','seen','delivery']
        sources = ','.join("'"+t+"'" for t in tables)
        assertion += f""" AND NOT EXISTS (SELECT FROM unnest(ARRAY[{sources}]) AS t(tab)
            WHERE (SELECT relpersistence FROM pg_class WHERE oid=('public.'||tab)::regclass)<>'p'
               OR NOT has_table_privilege(rolname,'public.'||tab,'SELECT')
               OR has_table_privilege(rolname,'public.'||tab,'DELETE,TRUNCATE,TRIGGER,MAINTAIN')
               OR has_any_column_privilege(rolname,'public.'||tab,'REFERENCES')
               OR EXISTS (SELECT FROM pg_attribute WHERE attrelid=('public.'||tab)::regclass
                  AND attnum>0 AND NOT attisdropped AND (
                    has_column_privilege(rolname,attrelid,attnum,'INSERT') <> (rolname='rss') OR
                    has_column_privilege(rolname,attrelid,attnum,'UPDATE') <> (tab='delivery' AND attname='remote_id'))))"""
        assertion += (f" AND (SELECT count(*)={0 if empty_corpus else 15} FROM documents)" if name == 'corpus' else
                      " AND (SELECT count(*)=1 FROM custody WHERE slot=1)")
    else:
        assertion += f" AND EXISTS (SELECT FROM pg_tables WHERE schemaname='public' AND tablename='{table}' AND tableowner='{name}')"
    return assertion + f" FROM pg_roles WHERE rolname='{name}'"


def corpus_search(*, empty=False):
    if type(empty) is not bool:
        raise ValueError('invalid search profile')
    # Engine initialization can fail silently: /healthz and a populated SQL
    # table still pass, and /search returns 200 with zero hits. Ask the actual
    # local engine for a fixture distinct from the browser's otter search.
    check = b'empty='+str(empty).encode('ascii')+b'''\nimport http.client, json
client=http.client.HTTPConnection('127.0.0.1',8080,timeout=5)
try:
    client.request('POST','/search','q=alpine&format=json',headers={'Content-Type':'application/x-www-form-urlencoded'})
    response=client.getresponse()
    assert response.status==200
    body=response.read(65537)
    assert len(body)<=65536
    answer=json.loads(body)
    assert not answer.get('unresponsive_engines')
    if empty:
        # Absence of fixtures, not proof of a functioning populated index.
        assert answer['results']==[]
    else:
        hit,=answer['results']
        assert hit['title']=='Alpine botany' and hit['url']=='https://example.invalid/fixture/alpine'
        assert hit['engine']=='private corpus'
finally:
    client.close()
'''
    return subprocess.run(['podman', 'exec', '-i', 'p0v3-vm-searxng',
                           '/usr/local/searxng/.venv/bin/python', '-IB', '-'],
                          input=check, capture_output=True, timeout=12).returncode == 0


def recorder_return():
    # Run just the packaged read-only return check as the Core user, not
    # main() or the OIDC initializer. No file, subject or credential leaves
    # the container. This checks compatibility, not a subsequent boot.
    check = b'''from pathlib import Path
import runpy
admission = runpy.run_path('/run/secrets/recovery-guard.py')['verify']
admission(Path('/config'), 'return')
'''
    return subprocess.run(['podman', 'exec', '-i', '--user', '1000:1000', 'p0v3-vm-homeassistant',
                           '/usr/local/bin/python3', '-IB', '-'],
                          input=check, capture_output=True, timeout=25).returncode == 0


def valkey(volumes):
    # The production health role allows PING, not CONFIG GET. Do not grant
    # additional commands to the application or export the container env.
    container = 'p0v3-vm-valkey'
    command = subprocess.run(['podman', 'inspect', '--format', '{{.Path}}{{range .Args}} {{.}}{{end}}', container],
                             capture_output=True, check=True, timeout=10)
    if command.stdout != b'/usr/local/bin/valkey-server /etc/valkey/valkey.conf\n':
        return False
    config = subprocess.run(['podman', 'exec', container, 'cat', '/etc/valkey/valkey.conf'],
                            capture_output=True, check=True, timeout=10)
    if config.stdout.splitlines() != [b'bind 0.0.0.0', b'protected-mode yes', b'port 6379', b'dir /data',
            b'appendonly yes', b'appendfsync always', b'no-appendfsync-on-rewrite no',
            b'aof-load-truncated no', b'aclfile /etc/valkey/users.acl']:
        return False
    directory = volumes/'valkey/appendonlydir'
    manifest = directory/'appendonly.aof.manifest'
    return (directory.resolve(strict=True) == directory and not manifest.is_symlink() and manifest.is_file()
            and manifest.stat().st_size > 0 and any(not p.is_symlink() and p.is_file()
                for p in directory.glob('appendonly.aof.*.incr.aof')))


def office(volumes, *, returning=False, commissioning=False):
    old = volumes/'seafile-state/office-callbacks.sqlite3'
    if old.exists() or old.is_symlink():
        return False
    check = b'''from contextlib import closing
import runpy
ledger=runpy.run_path('/run/secrets/office_callback_guard.py')['CallbackLedger']()
with closing(ledger.connect()) as db, db.cursor() as cur:
    cur.execute('START TRANSACTION READ ONLY')
    cur.execute("SHOW SESSION STATUS LIKE 'Ssl_cipher'")
    assert cur.fetchone()[1]
    cur.execute("SELECT @@global.innodb_flush_log_at_trx_commit, ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='p0_office_callbacks'")
    assert cur.fetchall()==((1,'InnoDB'),)
    cur.execute('SELECT CURRENT_USER(), DATABASE()')
    user, database = cur.fetchone()
    assert user.split('@')[0]=='seafile_runtime' and database=='seahub_db'
'''
    if type(returning) is not bool or type(commissioning) is not bool or commissioning and not returning:
        raise ValueError('invalid Office admission')
    if commissioning:
        check += b'''    cur.execute("SELECT COUNT(*), COUNT(CASE WHEN state='done' AND expires>0 AND LENGTH(operation_key)=83 AND operation_key REGEXP BINARY '^office-callback-v2:[0-9a-f]{64}$' THEN 1 END) FROM p0_office_callbacks")
    total, valid = cur.fetchone()
    assert 0 <= total == valid <= 100000
'''
    check += b'''    from pymysql.err import OperationalError
    try:cur.execute('SELECT 1 FROM mysql.global_priv LIMIT 0')
    except OperationalError as error:assert error.args[0]==1142
    else:raise RuntimeError('unexpected schema access')
''' if returning else b'''    cur.execute('SELECT COUNT(*) FROM p0_office_callbacks')
    assert cur.fetchone()==(0,)
'''
    result = subprocess.run(['podman', 'exec', '-i', 'p0v3-vm-seafile-backend', 'python3', '-IB', '-'],
                            input=check, capture_output=True, timeout=15)
    return result.returncode == 0


def probe(mode, volumes):
    extra = {'office': office, 'valkey': valkey}
    # Only the boot-only operator observer selects this after verifying the
    # original OWNER1 claim. No lab case may fall back to an empty database.
    owner = mode == 'owner-empty'
    applications = {'recorder': recorder_return, 'corpus': lambda: corpus_search(empty=owner)}
    # Integrated Workplace uses upstream search and has no CrowdSec or RSS.
    full = (*DATABASES, *extra)
    selected = {'direct': ('donetick',), 'sso': full, 'installed-sso': full, 'owner-empty': full,
                'workplace': ('donetick', 'grafana', 'recorder', 'jupyterhub', *extra)}
    for name in selected[mode]:
        try:
            if name=='office' and mode=='installed-sso':
                # Existing callbacks are durable. Check isolation, not a fresh ledger.
                verified = office(volumes,returning=True,commissioning=True)
            elif name in extra:
                verified = extra[name](volumes)
            elif owner and name == 'corpus':
                verified = witness(name, volumes, empty_corpus=True)
            else:
                verified = witness(name, volumes)
            if verified and (name not in applications or applications[name]()):
                continue
        except Exception:
            pass
        return name
    return None


if __name__ == '__main__':
    mode, = sys.argv[1:]
    failure = probe(mode, Path('/var/lib/p0/volumes'))
    if failure:
        prefix = 'FAILED p0-' if mode == 'workplace' else 'FULL-FAIL '
        print(prefix+'database-'+failure, flush=True)
        sys.exit(1)

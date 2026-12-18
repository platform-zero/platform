#!/usr/bin/python3 -IB
"""Reject missing SQL bindings and shared SQLite settings at final Debian assembly.

Check the actual packaged units and templates (including alternate rosters),
not just a compiler plan. This is not a scan of vendor binaries or user files.
"""
import hashlib
import json
from pathlib import Path
import re
import sys


def require(ok, name):
    if not ok:
        raise ValueError('unreviewed database binding: ' + name)


def client_policy():
    # Independently reviewed assembly input. Never infer a grant or SQL pin from a compiled bundle.
    def unique(pairs):
        require(len(pairs) == len(dict(pairs)), 'duplicate policy key')
        return dict(pairs)

    records = json.loads(Path(__file__).with_name('postgres-clients.json').read_bytes(), object_pairs_hook=unique)
    require(isinstance(records, list) and records, 'empty client policy')
    clients, sql, formats = {}, {}, {}
    for record in records:
        require(set(record) == {'database', 'clients', 'connection', 'bootstrapSha256'}, 'client fields')
        db = record['database']
        require(re.fullmatch('[a-z][a-z0-9]{0,30}', db) and db not in sql and db not in ('all', 'admin', 'postgres', 'replication'), db)
        require(re.fullmatch('[0-9a-f]{64}', record['bootstrapSha256']), db)
        require(record['connection'] in ('libpq', 'password', 'recorder', 'hub', 'grafana'), db)
        require(isinstance(record['clients'], list) and record['clients'], db)
        for name in record['clients']:
            require(re.fullmatch('[a-z][a-z0-9-]{0,39}', name) and name not in clients and
                    name not in ('postgres', 'postgres-init') and not name.endswith(('-db-init', '-db-finalize')), db)
            clients[name] = db
        sql[db] = record['bootstrapSha256']
        formats[db] = record['connection']
    return clients, sql, formats


CLIENTS, BOOTSTRAP_SQL, FORMATS = client_policy()


def connection(db):
    password = '{{p0:hex:postgres-' + db + '}}'
    ca = '/run/secrets/postgres-ca.pem'
    if FORMATS[db] in ('recorder', 'hub'):
        key = 'P0_RECORDER_URL' if FORMATS[db] == 'recorder' else 'P0_HUB_DB_URL'
        return {key: f'postgresql+psycopg2://{db}:{password}@postgres:5432/{db}?sslmode=verify-full&sslrootcert={ca}'}
    if FORMATS[db] == 'libpq':
        return dict(PGHOST='postgres', PGPORT='5432', PGDATABASE=db, PGUSER=db,
                    PGPASSWORD=password, PGSSLMODE='verify-full', PGSSLROOTCERT=ca)
    if FORMATS[db] == 'grafana':
        return dict(GF_DATABASE_TYPE='postgres', GF_DATABASE_HOST='postgres:5432', GF_DATABASE_NAME=db,
                    GF_DATABASE_USER=db, GF_DATABASE_PASSWORD=password, GF_DATABASE_SSL_MODE='verify-full',
                    GF_DATABASE_CA_CERT_PATH=ca, GF_DATABASE_MAX_OPEN_CONN='10')
    return dict(P0_DB_PASSWORD=password)


ADMIN = 'Network=p0v3-vm-net-db-admin.network'
CA = 'Volume=/var/lib/p0/inputs/postgres-ca.pem:/run/secrets/postgres-ca.pem:ro,rprivate'
HBA_PREFIX = '''local all postgres trust
local all all reject
hostnossl all all 0.0.0.0/0 reject
hostnossl all all ::/0 reject
hostssl all postgres 0.0.0.0/0 scram-sha-256
hostssl all postgres ::/0 scram-sha-256'''.splitlines()


def credential_readers(bundle, units):
    # A private network alone does not protect the password from another
    # consumer of the same file, a bind mount, or a copied render slot.
    scoped = set(CLIENTS.values())
    for path in bundle.glob('site-*templates/*'):
        if not path.is_file():
            continue
        slots = set(re.findall(rb'\{\{p0:hex:postgres-([a-z0-9-]+)\}\}', path.read_bytes()))
        for slot in slots:
            db = slot.decode('ascii')
            if db not in scoped and db != 'admin':
                continue
            env = path.name
            if db == 'admin':
                if env == 'postgres-bootstrap.env':
                    allowed = {'postgres-init'}
                else:
                    require(env == 'wikijs-admin.env' or env.endswith('-db-admin.env'), env)
                    owner = 'wikijs' if env == 'wikijs-admin.env' else env.removesuffix('-db-admin.env')
                    allowed = {owner+'-db-init', owner+'-db-finalize'}
            elif env == db+'-db-admin.env':
                allowed = {db+'-db-init'}
            else:
                allowed = {name for name, role in CLIENTS.items() if role == db}
            needle = '/var/lib/p0/inputs/'+env
            readers = {name for name, unit in units.items() if needle in unit}
            require(readers and readers <= allowed, env)
            for name in readers:
                uses = [line for line in units[name].splitlines() if needle in line and line != 'AssertPathExists='+needle]
                require(uses == ['EnvironmentFile='+needle], env)


def server_policy(bundle, units):
    # HBA is first-match. A correct final rule cannot compensate for an
    # earlier, broader allow, even if all current connections use TLS.
    server = units['postgres']
    mount = 'Volume=/var/lib/p0/inputs/postgres-hba.conf:/run/secrets/postgres-hba.conf:ro,rprivate'
    require(ADMIN in server.splitlines() and mount in server.splitlines() and
            server.count('hba_file=') == server.count('ssl=') == 1 and
            '"ssl=on"' in server and '"hba_file=/run/secrets/postgres-hba.conf"' in server, 'postgres')
    for name, unit in units.items():
        if name == 'postgres':
            continue
        if any(s in unit for s in ('net-db-admin.network', '-db-admin.env', 'wikijs-admin.env', 'postgres-bootstrap.env')):
            require((name == 'postgres-init' or name.endswith(('-db-init', '-db-finalize'))) and
                    'Type=oneshot' in unit.splitlines() and ADMIN in unit.splitlines(), name)
    scoped = set(CLIENTS.values())
    for path in [(bundle/'site-templates/postgres-hba.conf'), *bundle.glob('site-*-templates/postgres-hba.conf')]:
        lines = path.read_text().splitlines()
        require(lines[:len(HBA_PREFIX)] == HBA_PREFIX, path.name)
        rules = lines[len(HBA_PREFIX):]
        seen = set()
        require(len(rules) % 2 == 0, path.name)
        for ipv4, ipv6 in zip(rules[::2], rules[1::2], strict=True):
            match = re.fullmatch(r'hostssl ([a-z0-9]+) ([a-z0-9_,]+) 0\.0\.0\.0/0 scram-sha-256', ipv4)
            require(match and ipv6 == ipv4.replace('0.0.0.0/0', '::/0'), path.name)
            db, users = match.groups()
            require(db not in ('all', 'replication') and db not in seen and
                    all(u == db or (db not in scoped and u in (db+'_migration', db+'_migrate', db+'_runtime'))
                        for u in users.split(',')), path.name)
            seen.add(db)
        require(seen & scoped == {db for db in scoped if db+'-db-init' in units}, path.name)


def bootstrap(bundle, db, unit, *, operator=None):
    env = db+'-db-admin.env'
    sql = db+'-db-setup.sql'
    keys = ('Network=', 'Environment', 'Volume=', 'Entrypoint=', 'Exec=', 'Type=', 'User=')
    require([s for s in unit.splitlines() if s.startswith(keys)] == [
        ADMIN, 'User=999:999', 'EnvironmentFile=/var/lib/p0/inputs/'+env, CA,
        f'Volume=/var/lib/p0/inputs/{sql}:/run/secrets/{sql}:ro,rprivate',
        'Entrypoint="/usr/lib/postgresql/17/bin/psql"',
        f'Exec="-X" "-v" "ON_ERROR_STOP=1" "-f" "/run/secrets/{sql}"', 'Type=oneshot'], db+'-db-init')
    for path in [bundle/'site-templates'/sql, *bundle.glob('site-*-templates/'+sql)]:
        # No interchangeable SQL allowlist. Only a complete checked OWNER1
        # directory may omit the fixture rows, never the base or a lab overlay.
        pin = BOOTSTRAP_SQL[db]
        if db == 'corpus' and path.parent == operator:
            pin = '978f511aba7db9fa527206aedd606fc7f3f1069264209b1368ea95ac108ddb49'
        require(not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest() == pin, sql)
    for path in [bundle/'site-templates'/env, *bundle.glob('site-*-templates/'+env)]:
        require(path.read_text().splitlines() == [
            'PGHOST=postgres', 'PGDATABASE=postgres', 'PGUSER=postgres', 'PGPASSWORD={{p0:hex:postgres-admin}}',
            'PGSSLMODE=verify-full', 'PGSSLROOTCERT=/run/secrets/postgres-ca.pem',
            'P0_DB_PASSWORD={{p0:hex:postgres-'+db+'}}'], env)


def check(bundle):
    units = {p.stem.removeprefix('p0v3-vm-'): p.read_text() for p in (bundle/'units').glob('*.container')}
    templates = bundle/'site-templates'
    for path in bundle.glob('site-*templates/*-db-setup.sql'):
        db = path.name.removesuffix('-db-setup.sql')
        require(db in BOOTSTRAP_SQL and db+'-db-init' in units and 'postgres' in units, path.name)
    for unit in units.values():
        for db in re.findall(r'^Network=p0v3-vm-net-([a-z0-9-]+)-pg\.network', unit, re.M):
            require(db in BOOTSTRAP_SQL and db+'-db-init' in units and 'postgres' in units, db)
    operator = None
    if any(bundle.glob('site-operator-*')):
        import runpy
        require('corpus-db-init' in units and 'searxng' in units, 'incomplete operator database profile')
        checker = runpy.run_path(str(Path(__file__).resolve().parent/'domain/owner_release.py'))
        operator = checker['check_bundle'](bundle)
    release = bundle/'release-inputs'
    for root in [release, bundle/'units', *bundle.glob('site-*templates')]:
        for p in root.glob('*'):
            if p.suffix in ('.env', '.ini', '.yaml', '.yml', '.conf', '.toml', '.container', '.py', '.sh'):
                require('sqlite' not in p.read_text().lower(), p.name)
    if 'postgres' in units:
        for name, unit in units.items():
            require(all(re.match(r'^(?:[a-zA-Z]+=|\[|#|$)', line) and not line.endswith('\\')
                        for line in unit.splitlines()), name)
        server_policy(bundle, units)
        credential_readers(bundle, units)
    for name, unit in units.items():
        if name not in CLIENTS and name not in {db+'-db-init' for db in CLIENTS.values()}:
            continue
        for line in unit.splitlines():
            if line.startswith('PodmanArgs='):
                require(re.fullmatch(r'PodmanArgs=--memory=[0-9]+m --pids-limit=512 --stop-timeout=30 --image-volume=ignore', line), name)
            require(not line.startswith(('Environment=', 'EnvironmentHost=', 'Secret=', 'GlobalArgs=', 'Mount=')), name)
        if name not in CLIENTS:
            bootstrap(bundle, name.removesuffix('-db-init'), unit, operator=operator)
            continue
        db = CLIENTS[name]
        if name == 'searxng' and (templates/'searxng-settings.yml').read_text().startswith('# P0 search: upstream-web-v2\n'):
            require('corpus-db-init' not in units and 'net-corpus-pg.' not in unit and 'postgres-ca.pem' not in unit and
                    [s for s in unit.splitlines() if s.startswith('EnvironmentFile=')] == [
                        'EnvironmentFile=/usr/share/p0/release-inputs/searxng-searxng.env'], name)
            raw = (release/'searxng-searxng.env').read_text()
            require('postgres-' not in raw and not any(s.lstrip().startswith('PG') for s in raw.splitlines()), name)
            continue
        require('postgres' in units and db+'-db-init' in units, name)
        network = 'Network=p0v3-vm-net-'+db+'-pg.network'
        require(network in unit.splitlines() and network in units['postgres'].splitlines() and
                'net-db-admin.network' not in unit and '-db-admin.env' not in unit and
                CA in unit.splitlines(), name)
        peers = {n for n, u in units.items() if network in u.splitlines()}
        require(peers == {'postgres'} | {n for n, database in CLIENTS.items() if database == db and n in units}, name)
        envs = re.findall(r'^EnvironmentFile=/var/lib/p0/inputs/([a-z0-9.-]+\.env)$', unit, re.M)
        require(len(envs) == 1 and unit.count('EnvironmentFile=') == 1, name)
        env = envs[0]
        if db == 'recorder':
            require([line for line in unit.splitlines() if line.startswith(('Entrypoint=', 'Exec='))] == [
                'Entrypoint="/usr/local/bin/python3"', 'Exec="-IB" "/run/secrets/recovery-guard.py"'], name)
            require('Volume=/usr/share/p0/release-inputs/homeassistant-recovery-guard.py:/run/secrets/recovery-guard.py:ro,rprivate'
                    in unit.splitlines() and [s for s in unit.splitlines() if s.startswith('Restart')] == ['Restart=no'], name)
        for path in [templates/env, *bundle.glob('site-*-templates/'+env)]:
            raw = path.read_text()
            require(re.findall(r'\{\{p0:hex:postgres-([^}]+)\}\}', raw) == [db], env)
            # Reject duplicate keys and connection-string overrides (including
            # libpq PGHOSTADDR), not just the absence of the intended line.
            keys = ('PG', 'GF_DATABASE_', 'P0_DB_', 'P0_HUB_DB_URL', 'P0_RECORDER_URL', 'P0_HOME_OWNER')
            actual = [line for line in raw.splitlines() if line.lstrip().startswith(keys)]
            expected = [key+'='+value for key, value in connection(db).items()]
            if db == 'recorder':
                oidc = 'homeassistant-oidc-init.py' in units.get('homeassistant-config-init', '')
                expected.append('P0_HOME_OWNER=' + ('{{p0:uuid:site-owner-sub}}' if oidc else 'native'))
            require(sorted(actual) == sorted(expected), env)
    for name, path, marker in [
        ('donetick', templates/'donetick-selfhosted.yaml', 'type: postgres'),
        ('donetick-actors-init', templates/'donetick-actor-enroll.yaml', 'type: postgres'),
        ('homeassistant', templates/'homeassistant-configuration.yaml', 'db_url: !env_var P0_RECORDER_URL'),
        ('homeassistant', release/'homeassistant-recovery-guard.py', 'psycopg2.connect('),
        ('homeassistant', release/'homeassistant-recovery-guard.py', '/run/secrets/recorder-boot'),
        ('hub-controller', release/'jupyterhub-hub-config.py', "os.environ.pop('P0_HUB_DB_URL')"),
        ('guard', templates/'crowdsec-crowdsec.yaml', 'type: postgresql'),
        ('guard', templates/'crowdsec-crowdsec.yaml', 'sslmode: verify-full'),
        ('guard', templates/'crowdsec-crowdsec.yaml', 'ssl_ca_cert: /run/secrets/postgres-ca.pem'),
        ('corpus-db-init', templates/'searxng-settings.yml', 'engine: p0_corpus'),
        ('seafile-backend', release/'seafile-office-callback-guard.py', 'INSERT INTO p0_office_callbacks'),
    ]:
        if name in units and (name != 'seafile-backend' or 'office_callback_guard.py' in units[name]):
            alternates = bundle.glob('site-*-templates/'+path.name) if path.parent == templates else ()
            for selected in [path, *alternates]:
                require(marker in selected.read_text(), selected.name)


if __name__ == '__main__':
    check(Path(sys.argv[1]))

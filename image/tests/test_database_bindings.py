import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

spec = importlib.util.spec_from_file_location('check_databases', Path(__file__).resolve().parents[1]/'check-databases.py')
database = importlib.util.module_from_spec(spec)
spec.loader.exec_module(database)


class Assembly(unittest.TestCase):
    def test_unregistered_bootstrap_and_network_are_not_ignored(self):
        extra = self.env.parent/'other-db-setup.sql'
        extra.write_text('SELECT 1;')
        with self.assertRaisesRegex(ValueError, 'other-db-setup.sql'):
            database.check(self.bundle)
        extra.unlink()
        self.client.write_text(self.client.read_text()+'Network=p0v3-vm-net-other-pg.network\n')
        with self.assertRaisesRegex(ValueError, 'other'):
            database.check(self.bundle)

    def setUp(self):
        self.bundle = Path(self.enterContext(TemporaryDirectory()))
        self.units = self.bundle/'units'
        self.units.mkdir()
        self.network = 'Network=p0v3-vm-net-grafana-pg.network\n'
        self.client = self.units/'p0v3-vm-grafana.container'
        self.client.write_text(self.network + 'EnvironmentFile=/var/lib/p0/inputs/grafana-runtime.env\n'
            'Volume=/var/lib/p0/inputs/postgres-ca.pem:/run/secrets/postgres-ca.pem:ro,rprivate\n')
        (self.units/'p0v3-vm-postgres.container').write_text(self.network + database.ADMIN + '\n'
            'Volume=/var/lib/p0/inputs/postgres-hba.conf:/run/secrets/postgres-hba.conf:ro,rprivate\n'
            'Exec="-c" "ssl=on" "-c" "hba_file=/run/secrets/postgres-hba.conf"\n')
        self.env = self.bundle/'site-templates/grafana-runtime.env'
        self.env.parent.mkdir()
        self.hba = self.env.parent/'postgres-hba.conf'
        self.hba.write_text('\n'.join(database.HBA_PREFIX)+'\n')
        self.bootstrap('grafana')
        self.env.write_text('GF_DATABASE_PASSWORD={{p0:hex:postgres-grafana}}\nGF_DATABASE_TYPE=postgres\n'
            'GF_DATABASE_HOST=postgres:5432\nGF_DATABASE_NAME=grafana\nGF_DATABASE_USER=grafana\n'
            'GF_DATABASE_MAX_OPEN_CONN=10\nGF_DATABASE_SSL_MODE=verify-full\n'
            'GF_DATABASE_CA_CERT_PATH=/run/secrets/postgres-ca.pem\n')
        database.check(self.bundle)

    def bootstrap(self, db):
        self.hba.write_text(self.hba.read_text()+f'hostssl {db} {db} 0.0.0.0/0 scram-sha-256\n'
                            f'hostssl {db} {db} ::/0 scram-sha-256\n')
        (self.units/f'p0v3-vm-{db}-db-init.container').write_text(
            'Network=p0v3-vm-net-db-admin.network\nUser=999:999\n'
            f'EnvironmentFile=/var/lib/p0/inputs/{db}-db-admin.env\n' + database.CA + '\n'
            f'Volume=/var/lib/p0/inputs/{db}-db-setup.sql:/run/secrets/{db}-db-setup.sql:ro,rprivate\n'
            'Entrypoint="/usr/lib/postgresql/17/bin/psql"\n'
            f'Exec="-X" "-v" "ON_ERROR_STOP=1" "-f" "/run/secrets/{db}-db-setup.sql"\nType=oneshot\n')
        (self.env.parent/f'{db}-db-setup.sql').write_text(
            "\\getenv credential P0_DB_PASSWORD\n"
            f"CREATE ROLE {db} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'credential';\n"
            f"CREATE DATABASE {db} TEMPLATE template0 ENCODING 'UTF8';\n"
            f'REVOKE ALL ON DATABASE {db} FROM PUBLIC;\nGRANT CONNECT ON DATABASE {db} TO {db};\n'
            f'\\connect {db}\nREVOKE ALL ON SCHEMA public FROM PUBLIC;\nGRANT USAGE ON SCHEMA public TO {db};\n'
            f'GRANT CREATE ON SCHEMA public TO {db};\nGRANT TEMPORARY ON DATABASE {db} TO {db};\n')
        (self.env.parent/f'{db}-db-admin.env').write_text(
            'PGHOST=postgres\nPGDATABASE=postgres\nPGUSER=postgres\nPGPASSWORD={{p0:hex:postgres-admin}}\n'
            'PGSSLMODE=verify-full\nPGSSLROOTCERT=/run/secrets/postgres-ca.pem\n'
            'P0_DB_PASSWORD={{p0:hex:postgres-'+db+'}}\n')

    def test_hba_order_cross_database_and_family_must_match(self):
        original = self.hba.read_text()
        for bad in ('host all all 0.0.0.0/0 trust\n'+original, original.replace('grafana grafana','grafana donetick'),
                    original.replace('::/0 scram-sha-256','::/0 trust'), original.replace('nossl','ssl'),
                    original.rsplit('\n',2)[0]+'\n', original+'hostssl all all ::/0 scram-sha-256\n'):
            self.hba.write_text(bad)
            with self.assertRaises(ValueError):database.check(self.bundle)

    def test_admin_must_be_scoped_to_a_oneshot_with_verified_tls(self):
        unit = self.units/'p0v3-vm-grafana-db-init.container'
        reviewed = unit.read_text()
        for bad in (reviewed.replace('Type=oneshot','Type=simple'), reviewed + self.network,
                    reviewed.replace('ON_ERROR_STOP=1','ON_ERROR_STOP=0'), reviewed+'PodmanArgs=--env-file=/other\n'):
            unit.write_text(bad)
            with self.assertRaises(ValueError):database.check(self.bundle)
        unit.write_text(reviewed)
        env = self.env.parent/'grafana-db-admin.env'
        original = env.read_text()
        for bad in (original.replace('verify-full','require'), original+'PGPORT=1234\n',
                    original.replace('postgres-grafana','postgres-other')):
            env.write_text(bad)
            with self.assertRaises(ValueError):database.check(self.bundle)
        env.write_text(original)
        (self.units/'p0v3-vm-unrelated.container').write_text(database.ADMIN+'\n')
        with self.assertRaises(ValueError):database.check(self.bundle)

    def test_partial_operator_overlay_cannot_change_sql_policy(self):
        (self.bundle/'site-operator-sso-templates').mkdir()
        with self.assertRaisesRegex(ValueError, 'incomplete operator database profile'):
            database.check(self.bundle)

    def test_admin_sql_must_be_reviewed_in_every_roster(self):
        self.assertEqual(database.BOOTSTRAP_SQL.keys(), set(database.CLIENTS.values()))
        path = self.env.parent/'grafana-db-setup.sql'
        alternate = self.bundle/'site-full-sso-templates'/path.name
        alternate.parent.mkdir()
        raw = path.read_bytes()
        alternate.write_bytes(raw)
        database.check(self.bundle)
        for file in (path, alternate):
            for bad in (raw.replace(b'NOSUPERUSER', b'SUPERUSER'), raw+b'GRANT CREATE ON DATABASE grafana TO PUBLIC;\n'):
                file.write_bytes(bad)
                with self.assertRaisesRegex(ValueError,'grafana-db-setup.sql'):database.check(self.bundle)
            file.write_bytes(raw)

    def test_network_isolation_does_not_allow_foreign_password_readers(self):
        other = self.units/'p0v3-vm-unrelated.container'
        for line in ('EnvironmentFile=/var/lib/p0/inputs/grafana-runtime.env',
                     'Volume=/var/lib/p0/inputs/grafana-runtime.env:/other:ro,rprivate',
                     'EnvironmentFile=/var/lib/p0/inputs/other.env'):
            if line.endswith('/other.env'):
                (self.env.parent/'other.env').write_text('OTHER={{p0:hex:postgres-grafana}}\n')
            other.write_text(line+'\n')
            with self.assertRaises(ValueError):database.check(self.bundle)
        (self.env.parent/'other.env').write_text('OTHER={{p0:hex:postgres-admin}}\n')
        with self.assertRaises(ValueError):database.check(self.bundle)

    def test_web_only_search_cannot_inherit_corpus_environment(self):
        unit = self.units/'p0v3-vm-searxng.container'
        unit.write_text('EnvironmentFile=/usr/share/p0/release-inputs/searxng-searxng.env\n')
        (self.env.parent/'searxng-settings.yml').write_text('# P0 search: upstream-web-v2\n')
        env = self.bundle/'release-inputs/searxng-searxng.env'
        env.parent.mkdir()
        env.write_text('GRANIAN_PORT=8080\n')
        database.check(self.bundle)
        env.write_text('PGPASSWORD={{p0:hex:postgres-corpus}}\n')
        with self.assertRaises(ValueError):database.check(self.bundle)

    def test_cannot_drop_verification_or_override_it_in_another_profile(self):
        alternate = self.bundle/'site-full-sso-templates'/self.env.name
        alternate.parent.mkdir()
        for bad in ('GF_DATABASE_SSL_MODE=disable', 'GF_DATABASE_TYPE=sqlite3', 'GF_DATABASE_HOST=other',
                    'GF_DATABASE_URL=postgres://other', 'PGHOSTADDR=127.0.0.1', 'SECRET={{p0:hex:postgres-admin}}'):
            alternate.write_text(self.env.read_text()+bad+'\n')
            with self.assertRaises(ValueError):
                database.check(self.bundle)

    def test_unit_setting_cannot_redirect_a_reviewed_env_file(self):
        raw = self.client.read_text()
        for key in ('Environment=', ' Environment=', 'Environment =', 'GlobalArgs=--env='):
            self.client.write_text(raw+key+'GF_DATABASE_URL=postgres://other\n')
            with self.assertRaises(ValueError):
                database.check(self.bundle)

    def test_foreign_client_or_administrator_network(self):
        foreign = self.units/'p0v3-vm-unrelated.container'
        foreign.write_text(self.network)
        with self.assertRaises(ValueError):
            database.check(self.bundle)
        foreign.unlink()
        self.client.write_text(self.client.read_text()+'Network=p0v3-vm-net-db-admin.network\n')
        with self.assertRaises(ValueError):
            database.check(self.bundle)

    def test_recorder_requires_guard_as_launcher_and_original_subject(self):
        network = self.network.replace('grafana', 'recorder')
        postgres = self.units/'p0v3-vm-postgres.container'
        postgres.write_text(postgres.read_text() + network)
        self.bootstrap('recorder')
        (self.units/'p0v3-vm-homeassistant-config-init.container').write_text('Exec="-IB" "/run/secrets/homeassistant-oidc-init.py"\n')
        unit = self.units/'p0v3-vm-homeassistant.container'
        reviewed = (network + 'EnvironmentFile=/var/lib/p0/inputs/recorder-db.env\n'
            'Volume=/var/lib/p0/inputs/postgres-ca.pem:/run/secrets/postgres-ca.pem:ro,rprivate\n'
            'Volume=/usr/share/p0/release-inputs/homeassistant-recovery-guard.py:/run/secrets/recovery-guard.py:ro,rprivate\n'
            'Entrypoint="/usr/local/bin/python3"\nExec="-IB" "/run/secrets/recovery-guard.py"\nRestart=no\n')
        unit.write_text(reviewed)
        guard = self.bundle/'release-inputs/homeassistant-recovery-guard.py'
        guard.parent.mkdir()
        guard.write_text("psycopg2.connect()\nphase = '/run/secrets/recorder-boot'\n")
        (self.env.parent/'homeassistant-configuration.yaml').write_text('recorder:\n  db_url: !env_var P0_RECORDER_URL\n')
        env = self.env.parent/'recorder-db.env'
        connection = 'P0_RECORDER_URL=' + database.connection('recorder')['P0_RECORDER_URL'] + '\n'
        env.write_text(connection + 'P0_HOME_OWNER={{p0:uuid:site-owner-sub}}\n')
        database.check(self.bundle)
        for bad in [reviewed + 'Exec="-m" "homeassistant"\n', reviewed.replace('Exec=', '#Exec='),
                    reviewed + 'RestartForceExitStatus=100\n', reviewed + 'Restart=always\n',
                    reviewed.replace('guard.py:ro', 'guard.py:rw')]:
            unit.write_text(bad)
            with self.assertRaises(ValueError):
                database.check(self.bundle)
        unit.write_text(reviewed)
        env.write_text(connection + 'P0_HOME_OWNER=native\n')
        with self.assertRaises(ValueError):
            database.check(self.bundle)

    def test_unselected_service_does_not_allow_shared_sqlite_script(self):
        release = self.bundle/'release-inputs'
        release.mkdir()
        (release/'other.py').write_text('import sqlite3\n')
        with self.assertRaises(ValueError):
            database.check(self.bundle)

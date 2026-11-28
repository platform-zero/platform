#!/bin/sh
# Run against the exported image in the no-NIC worker, as UID 999 (postgres).
# Two disposable clusters, peer auth only; no site input or durable state.
set -eu
umask 077
export PATH=/usr/lib/postgresql/17/bin:/usr/bin:/bin LC_ALL=C TZ=UTC
export PGDATABASE=postgres PGUSER=postgres
root=$(mktemp -d /tmp/p0-r1-test.XXXXXXXX)
clean() {
    status=$?
    trap - EXIT
    for instance in source restored; do
        if [ -f "$root/$instance/data/postmaster.pid" ]; then
            pg_ctl -D "$root/$instance/data" -m fast -w -t 20 stop >/dev/null || status=1
        fi
        if [ "$status" -ne 0 ] && [ -f "$root/$instance/server.log" ]; then
            tail -60 "$root/$instance/server.log" >&2
        fi
    done
    rm -rf -- "$root"
    exit "$status"
}
trap clean EXIT
sql() { psql -X -v ON_ERROR_STOP=1 "$@"; }
boot() {
    PGHOST="$root/$1"
    export PGHOST
    mkdir "$PGHOST"
    initdb -D "$PGHOST/data" --locale=C --encoding=UTF8 --auth-local=peer --auth-host=reject >/dev/null
    pg_ctl -D "$PGHOST/data" -l "$PGHOST/server.log" -w -t 25 \
        -o "-c listen_addresses='' -c unix_socket_directories='$PGHOST' -c shared_preload_libraries=timescaledb -c timescaledb.telemetry_level=off" start
    sql <<'SQL'
CREATE EXTENSION timescaledb VERSION '2.31.0';
CREATE ROLE p0_build_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE ROLE p0_build_other NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
}
check() {
    sql <<'SQL'
SHOW server_version;
SHOW timescaledb.license;
DO $$ BEGIN
  IF current_setting('server_version_num') <> '170011'
     OR (SELECT extversion FROM pg_extension WHERE extname='timescaledb') IS DISTINCT FROM '2.31.0'
     OR current_setting('timescaledb.license') <> 'apache'
     OR NOT EXISTS (SELECT FROM timescaledb_information.hypertables
                    WHERE hypertable_schema='fixture' AND hypertable_name='sample') THEN
    RAISE EXCEPTION 'unexpected PostgreSQL/Timescale build or missing hypertable';
  END IF;
END $$;
SET ROLE p0_build_writer;
DO $$ BEGIN
  IF (SELECT (count(*),sum(value)) FROM fixture.sample) IS DISTINCT FROM ROW(2::bigint,40::bigint) THEN
    RAISE EXCEPTION 'fixture readback mismatch';
  END IF;
  BEGIN
    CREATE TABLE fixture.not_allowed (n integer);
    RAISE EXCEPTION 'unexpected writer DDL';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END $$;
RESET ROLE;
SET ROLE p0_build_other;
DO $$ BEGIN
  PERFORM value FROM fixture.sample;
  RAISE EXCEPTION 'unexpected cross-role read';
EXCEPTION WHEN insufficient_privilege THEN NULL;
END $$;
SQL
    sql -qAt -c "COPY (SELECT * FROM fixture.sample ORDER BY ts) TO STDOUT WITH (FORMAT csv)" > "$root/$1.csv"
}

boot source
sql <<'SQL'
CREATE SCHEMA fixture;
REVOKE ALL ON SCHEMA fixture FROM PUBLIC;
CREATE TABLE fixture.sample(ts timestamptz NOT NULL, value integer NOT NULL);
SELECT create_hypertable('fixture.sample', by_range('ts'));
DO $$ BEGIN
  CREATE MATERIALIZED VIEW fixture.rollup WITH (timescaledb.continuous) AS
    SELECT time_bucket('1 hour', ts) AS hour, sum(value) FROM fixture.sample GROUP BY 1 WITH NO DATA;
  RAISE EXCEPTION 'unexpected continuous aggregate support';
EXCEPTION WHEN feature_not_supported THEN
  RAISE NOTICE 'continuous aggregate denied: %', SQLERRM;
END $$;
DO $$ BEGIN
  PERFORM add_retention_policy('fixture.sample', drop_after => interval '1 day');
  RAISE EXCEPTION 'unexpected retention policy support';
EXCEPTION WHEN feature_not_supported THEN
  RAISE NOTICE 'retention policy denied: %', SQLERRM;
END $$;
GRANT USAGE ON SCHEMA fixture TO p0_build_writer;
GRANT SELECT,INSERT ON fixture.sample TO p0_build_writer;
SET ROLE p0_build_writer;
INSERT INTO fixture.sample VALUES ('2026-01-01 00:00Z', 17), ('2026-01-01 00:30Z', 23);
SQL
check source
pg_dump --format=custom --file="$root/fixture.dump"
pg_ctl -D "$PGHOST/data" -m fast -w -t 20 stop

boot restored
# Do not accidentally copy source data/catalogs or read from the source socket.
sql -qAt -c "SELECT to_regclass('fixture.sample') IS NULL" | grep -qx t
sql -c 'SELECT timescaledb_pre_restore()'
pg_restore --exit-on-error --dbname="$PGDATABASE" "$root/fixture.dump"
sql -c 'SELECT timescaledb_post_restore()'
check restored
cmp "$root/source.csv" "$root/restored.csv"
printf 'restored row digest: '
sha256sum < "$root/restored.csv"
sql <<'SQL'
BEGIN;
SET ROLE p0_build_writer;
INSERT INTO fixture.sample VALUES ('2026-02-01 00:00Z', 1);
ROLLBACK;
SQL
pg_ctl -D "$PGHOST/data" -m fast -w -t 20 stop
printf '%s\n' 'P0_R1_SQL_RESTORE_PASS: Apache hypertable, privilege and feature denials, fresh logical restore'

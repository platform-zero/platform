#!/bin/sh
# Build-only check, using peer auth on one private Unix socket. Not appliance qualification.
set -eu
umask 077
export PATH=/usr/lib/postgresql/17/bin:/usr/bin:/bin LC_ALL=C TZ=UTC
root=$(mktemp -d /tmp/p0-r1-test.XXXXXXXX)
clean() {
    if [ -f "$root/data/postmaster.pid" ]; then
        pg_ctl -D "$root/data" -m fast -w -t 20 stop >/dev/null || return
    fi
    rm -rf -- "$root"
}
trap clean EXIT
initdb -D "$root/data" --locale=C --encoding=UTF8 --auth-local=peer --auth-host=reject >/dev/null
pg_ctl -D "$root/data" -l "$root/server.log" -w -t 25 \
    -o "-c listen_addresses='' -c unix_socket_directories='$root' -c shared_preload_libraries=timescaledb -c timescaledb.telemetry_level=off" start
export PGHOST="$root" PGDATABASE=postgres PGUSER=postgres
psql -X -v ON_ERROR_STOP=1 <<'SQL'
CREATE EXTENSION timescaledb VERSION '2.31.0';
CREATE ROLE p0_build_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE ROLE p0_build_other NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE SCHEMA fixture;
REVOKE ALL ON SCHEMA fixture FROM PUBLIC;
CREATE TABLE fixture.sample(ts timestamptz NOT NULL, value integer NOT NULL);
SELECT create_hypertable('fixture.sample', by_range('ts'));
GRANT USAGE ON SCHEMA fixture TO p0_build_writer;
GRANT SELECT,INSERT ON fixture.sample TO p0_build_writer;
SET ROLE p0_build_writer;
INSERT INTO fixture.sample VALUES ('2026-01-01 00:00Z', 17), ('2026-01-01 00:30Z', 23);
DO $$ BEGIN
 IF (SELECT sum(value) FROM fixture.sample) IS DISTINCT FROM 40 THEN
   RAISE EXCEPTION 'hypertable readback mismatch';
 END IF;
END $$;
RESET ROLE;
SET ROLE p0_build_other;
DO $$ BEGIN
  PERFORM value FROM fixture.sample;
  RAISE EXCEPTION 'unexpected cross-role read';
EXCEPTION WHEN insufficient_privilege THEN NULL;
END $$;
SQL
printf '%s\n' 'P0_R1_BUILD_SMOKE: PG17/Timescale hypertable write/read and wrong-role denial'

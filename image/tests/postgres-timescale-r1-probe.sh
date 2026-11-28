#!/bin/bash
# Diagnostic guest observer; credentials stay in one UID-999 mount per client.
set -Eeuo pipefail
umask 077
export LC_ALL=C
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
phase=$1
site=/var/lib/p0
state=$site/state/p0-postgres-timescale
server=p0-slice-p0-postgres-timescale
segment=p0-slice-pg-r1
systemctl is-active --quiet "$server.service"
[[ -z $(podman port "$server") ]]
[[ $(podman network inspect --format '{{.Internal}}' "$segment") == true ]]
image=$(podman inspect --format '{{.Image}}' "$server")
[[ $image =~ ^(sha256:)?[a-f0-9]{64}$ ]]
mounts=$(podman inspect --format '{{range .Mounts}}{{.Destination}} {{end}}' "$server")
[[ $mounts != *'pgpass'* && $mounts != *'/p0/ca.pem'* ]]
ip=$(podman inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$server")
[[ $ip =~ ^[0-9.]+$ ]]
work=$(mktemp -d /run/p0-pg-observe.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
pclient() {
    local actor=$1 test_mode=$2
    shift 2
    local name=postgres-timescale ssl=verify-full auth=() hostaddr=()
    case $test_mode in
        normal) ;;
        tls-name) name=wrong.timescale.invalid; hostaddr=(--env "PGHOSTADDR=$ip") ;;
        plaintext) ssl=disable ;;
        bad-password) auth=(--env PGPASSWORD=0000) ;;
        *) return 2 ;;
    esac
    timeout 12 podman run -i --rm --pull=never --timeout=8 --network="$segment" --user=999:999 --read-only \
        --cap-drop=all --security-opt=no-new-privileges --image-volume=ignore --unsetenv-all --memory=128m --memory-swap=128m \
        --pids-limit=64 --log-driver=none --env LC_ALL=C --env "PGHOST=$name" --env PGPORT=5432 --env PGCONNECT_TIMEOUT=3 \
        --env PGDATABASE=p0_ts_fixture --env "PGUSER=p0_ts_$actor" --env "PGSSLMODE=$ssl" --env PGSSLROOTCERT=/p0/ca.pem \
        --env PGPASSFILE=/p0/client.pgpass "${auth[@]}" "${hostaddr[@]}" \
        -v "$state/tls/ca.pem:/p0/ca.pem:ro" -v "$state/clients/p0_ts_$actor.pgpass:/p0/client.pgpass:ro" \
        --entrypoint=/usr/lib/postgresql/17/bin/psql "$image" -XAtq -v ON_ERROR_STOP=1 -v VERBOSITY=verbose "$@"
}
reject() {
    local expected=$1
    shift
    if pclient "$@" >"$work/negative" 2>&1; then return 1; fi
    grep -Eq "$expected" "$work/negative"
}
identity=$(pclient writer normal -c "SELECT current_user||'|'||current_database()||'|'||ssl::text||'|'||version FROM pg_stat_ssl WHERE pid=pg_backend_pid()")
[[ $identity == 'p0_ts_writer|p0_ts_fixture|true|TLSv1.'? ]]
[[ $(pclient other normal -c 'SELECT current_user') == p0_ts_other ]]
[[ $(timeout 6 podman exec --user=999:999 "$server" /usr/lib/postgresql/17/bin/psql -XAtq -v ON_ERROR_STOP=1 \
    -h /tmp -U postgres -d p0_ts_fixture -c "SELECT extversion FROM pg_extension WHERE extname='timescaledb'; \
    SELECT count(*) FROM timescaledb_information.hypertables WHERE hypertable_schema='fixture' AND hypertable_name='sample';") == $'2.31.0\n1' ]]
reject '42501' other normal -c 'SELECT * FROM fixture.sample'
reject '42501' writer normal -c 'CREATE TABLE fixture.forbidden(id int)'
reject '42501' writer normal -c 'CREATE ROLE p0_unwanted LOGIN'
reject 'password authentication failed' writer bad-password -c 'SELECT 1'
reject 'does not match host name' writer tls-name -c 'SELECT 1'
reject 'pg_hba.conf rejects connection.*no encryption' writer plaintext -c 'SELECT 1'
case $phase in
    pg-origin) pclient writer normal -c "INSERT INTO fixture.sample VALUES ('2026-01-01 00:00Z',17),('2026-01-01 00:30Z',23)" ;;
    pg-restored) ;;
    *) exit 2 ;;
esac
rows=$(pclient writer normal -c 'SELECT count(*),sum(value),min(ts),max(ts) FROM fixture.sample')
[[ $rows == '2|40|'* ]]
witness=$(printf '%s' "$rows" | sha256sum | cut -d ' ' -f1)
ca=$(sha256sum "$state/tls/ca.pem" | cut -d ' ' -f1)
printf 'P0-PG-R1 %s %s %s %s %s\n' "$phase" "$(<"$site/site-id")" "$(<"$site/active")" "$ca" "$witness"

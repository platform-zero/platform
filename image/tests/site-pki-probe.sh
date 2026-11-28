#!/bin/bash
# Read-only observer, not installed in the release. No secret material in serial output.
set -eu
trap 'echo "Canonical observer failed at line $LINENO" >&2' ERR
mountpoint -q /var/lib/p0
cd /var/lib/p0/inputs
openssl verify -trusted postgres-ca.pem -purpose sslserver -verify_hostname postgres postgres.pem >/dev/null
if openssl verify -trusted postgres-ca.pem -verify_hostname not-postgres postgres.pem >/dev/null 2>&1; then exit 1; fi
[[ $(stat -c '%u:%g:%a' postgres-key.pem) == 999:999:400 ]]
[[ $(stat -c '%u:%g:%a' /var/lib/p0/pki/postgres/ca-key.pem) == 0:0:400 ]]
# Both services must have completed their generated native readiness checks.
systemctl is-active --quiet p0-appliance.service
for unit in postgres forgejo; do systemctl is-active --quiet "p0v3-vm-$unit.service"; done
# Reuse the selected PostgreSQL image, private graph network and real consumer credential.
image=$(podman inspect --format '{{.Image}}' p0v3-vm-postgres)
client=(podman run --rm --pull=never --network=p0v3-vm-net-forgejo-data --user=999:999 --read-only --cap-drop=all
    --security-opt=no-new-privileges --env-file /var/lib/p0/inputs/forgejo-runtime.env
    -v /var/lib/p0/inputs/postgres-ca.pem:/run/secrets/postgres-ca.pem:ro --entrypoint=psql)
result=$("${client[@]}" "$image" -XAt -v ON_ERROR_STOP=1 -c 'select current_user, ssl from pg_stat_ssl where pid = pg_backend_pid()')
[[ $result == 'forgejo|t' ]] || { echo 'verified PostgreSQL consumer login failed' >&2; exit 1; }
fp=$(sha256sum postgres-ca.pem postgres.pem | sha256sum)
printf 'P0-PKI postgres-public-identity=%s\n' "${fp%% *}"

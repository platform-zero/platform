#!/bin/bash
# Test-only OVMF observer. No SQL credentials or witness values go to argv or serial.
set -Eeuo pipefail
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
phase=$1
site=/var/lib/p0
state=$site/state/mariadb
image=72b6ab51626b71b6118295b90c9408e537ff1cfdaa0b35c9930e8c2ee49a47bf
systemctl is-active --quiet p0-slice-mariadb.service
[[ -z $(podman port p0-slice-mariadb) ]]
[[ $(stat -c '%u:%a' "$state" "$state/clients" "$state/clients/p0app.cnf" "$state/tls/server.key") == $'0:700\n0:700\n10000:600\n10000:600' ]]
mounts=$(podman inspect --format '{{range .Mounts}}{{.Destination}} {{end}}' p0-slice-mariadb)
[[ $(printf '%s' "$mounts" | tr ' ' '\n' | LC_ALL=C sort) == $'/p0/data\n/p0/tls' ]]
client() {
    local role=$1
    shift
    timeout 9 podman run -i --rm --timeout=7 --pull=never --user=10000:10000 --read-only --cap-drop=all \
        --security-opt=no-new-privileges --image-volume=ignore --unsetenv-all --pids-limit=64 --memory=128m \
        --memory-swap=128m --log-driver=none --network=container:p0-slice-mariadb \
        --volume="$state/clients/$role.cnf:/p0/client.cnf:ro" --volume="$state/tls/ca.pem:/p0/ca.pem:ro" \
        --entrypoint=/usr/bin/mariadb "$image" --defaults-file=/p0/client.cnf --host=127.0.0.1 \
        --batch --skip-column-names "$@" 2>/dev/null
}
health=$(client p0health --execute="SELECT CURRENT_USER(); SHOW SESSION STATUS LIKE 'Ssl_cipher'")
app=$(client p0app --execute="SELECT CURRENT_USER(); SHOW SESSION STATUS LIKE 'Ssl_cipher'")
[[ $health == p0health@%$'\nSsl_cipher\t'?* && $app == p0app@%$'\nSsl_cipher\t'?* ]]
if client p0health --skip-ssl --execute='SELECT 1' >/dev/null; then exit 1; fi
if client p0health --host=localhost --execute='SELECT 1' >/dev/null; then exit 1; fi
if client p0health --execute='SELECT * FROM p0_fixture.witness' >/dev/null; then exit 1; fi
if client p0app --execute='SELECT * FROM mysql.user' >/dev/null; then exit 1; fi
if client p0app --execute='CREATE TABLE p0_fixture.unwanted (id INT)' >/dev/null; then exit 1; fi
case $phase in
    origin|mutate)
        id=1
        [[ $phase == origin ]] || id=2
        value=$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')
        printf "INSERT INTO p0_fixture.witness VALUES (%s, '%s');\n" "$id" "$value" | client p0app >/dev/null
        ;;
    retained|restore|reboot) ;;
    *) exit 2 ;;
esac
witness=$(client p0app --execute='SELECT SHA2(value,256) FROM p0_fixture.witness WHERE id=1')
mutation=$(client p0app --execute='SELECT SHA2(value,256) FROM p0_fixture.witness WHERE id=2')
[[ $witness =~ ^[0-9a-f]{64}$ && ( -z $mutation || $mutation =~ ^[0-9a-f]{64}$ ) ]]
ca=$(sha256sum "$state/tls/ca.pem" | cut -d ' ' -f1)
printf 'P0-MARIA %s %s %s %s %s %s\n' "$phase" "$(<"$site/site-id")" "$(<"$site/active")" "$ca" "$witness" "${mutation:-absent}"

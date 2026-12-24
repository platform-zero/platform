#!/bin/bash
# Appended to a disposable, NIC-less OVMF observer. No site commissioning.
set -Eeuo pipefail
umask 077
if [[ ${1:-} == --ca-fixture ]]; then
    # CA supplies a new private directory, never the deployed volumes or tokens.
    [[ ( $# == 4 || $# == 5 ) && $2 =~ ^/var/lib/p0/\.ca-rss-[a-z0-9_]{8}$ && $3 =~ ^[a-f0-9]{64}$ && $4 =~ ^[a-f0-9]{64}$ ]]
    site=$2
    image=$3
    pg_image=$4
    [[ ! -L $site && $(stat -c '%u:%a' "$site") == 0:700 ]]
    if [[ $# == 4 ]]; then
        [[ -f /run/p0-ca-first-boot ]]
    else
        key=provider.mastodon-rss-publisher
        claim=/var/lib/p0/ca-claims/$key.inflight
        hold=/run/p0-ca-grants/$key.inflight
        [[ $5 =~ ^[a-f0-9]{64}$ && ! -L $claim && ! -L $hold && -f $claim && -f $hold ]]
        [[ $(stat -c '%u:%a:%h' "$claim") == 0:600:1 && $(stat -c '%u:%a:%h' "$hold") == 0:400:1 ]]
        [[ $(sha256sum < "$claim") == "$5  -" ]]
    fi
    proof=$site/proof
    mkdir "$site/volumes" "$proof"
    install -d -m 0700 -o 10000 -g 10000 "$site/volumes/mastodon-rss-state" "$proof/tls" "$proof/rss-inputs"
    install -m 0400 "${BASH_SOURCE[0]%/*}/smoke.py" "$proof/rss-smoke.py"
else
proof=/run/p0-proof
site=/var/lib/p0
mountpoint -q "$site"
[[ ! -e $site/site-id && ! -e $site/volumes && ! -e $site/oci-canonical ]]
for ((n=0;n<60;n++)); do
    [[ $(systemctl show -P ActiveState p0-site-prepare.service) == activating ]] && break
    sleep 1
done
[[ $n -lt 60 && $(systemctl show -P ExecStart p0-site-prepare.service) == *'argv[]=/usr/bin/sleep 3600 ;'* ]]
[[ $(systemctl show -P ActiveState p0v3-vm-postgres.service) == inactive ]]
[[ $(systemctl show -P ActiveState p0v3-vm-mastodon-rss-publisher.service) == inactive ]]
install -d -m 0700 "$site/volumes" "$site/oci-canonical"
install -d -m 0700 -o 10000 -g 10000 "$site/volumes/kopia-repository" "$site/volumes/mastodon-rss-state" "$proof/tls" "$proof/rss-inputs"
for name in kopia postgres-timescale mastodon-rss-publisher; do
    id=$(awk -F '\t' -v name="$name.oci" '$1==name{print $2}' /usr/share/p0/images.tsv)
    [[ $id =~ ^[a-f0-9]{64}$ ]]
    podman pull --quiet "oci-archive:/usr/share/p0/images/$name.oci" >/dev/null
    podman image exists "$id"
    case $name in postgres-timescale) pg_image=$id;; mastodon-rss-publisher) image=$id;; esac
done
bash "$proof/kopia-smoke.sh" "$image"
fi
# Only loopback is shared. PostgreSQL socket, data, key and bootstrap credential
# are not mounted in the application. Use the actual compiled provisioning SQL.
install -d -m 0700 -o 999 -g 999 "$site/volumes/pg-test" "$proof/postgres"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$proof/postgres/key" -out "$proof/postgres/cert" \
    -days 1 -subj '/CN=postgres' -addext 'subjectAltName=DNS:postgres' >/dev/null 2>&1
openssl rand -hex 32 >"$proof/postgres/admin"
openssl rand -hex 32 >"$proof/postgres/client"
install -m 0400 -o 10000 -g 10000 "$proof/postgres/cert" "$proof/rss-inputs/postgres-ca.pem"
install -m 0400 /usr/share/p0/site-templates/rss-db-setup.sql "$proof/postgres/setup.sql"
chown 999:999 "$proof"/postgres/*
pg=$(podman run -d --rm --network=none --pull=never --read-only --cap-drop=all --user 999:999 \
    --security-opt=no-new-privileges --image-volume=ignore --memory=768m --pids-limit=128 \
    --tmpfs /var/run/postgresql:rw,nosuid,nodev,mode=1777,size=32m \
    -v "$proof/postgres:/proof:ro,rprivate" -v "$site/volumes/pg-test:/pg:rw,rprivate" \
    --entrypoint=/bin/sh "$pg_image" -ec '
    initdb -D /pg -U postgres --pwfile=/proof/admin --auth-local=trust --auth-host=scram-sha-256 >/dev/null
    exec postgres -D /pg -c listen_addresses=127.0.0.1 -c ssl=on -c ssl_cert_file=/proof/cert -c ssl_key_file=/proof/key')
[[ $pg =~ ^[a-f0-9]{64}$ ]]
trap 'podman stop -t 60 "$pg" >/dev/null' EXIT
for ((n=0;n<90;n++));do
    if podman exec "$pg" pg_isready -q -U postgres; then break; fi
    sleep 1
done
[[ $n -lt 90 ]]
podman exec "$pg" /bin/sh -ec 'P0_DB_PASSWORD=$(cat /proof/client); export P0_DB_PASSWORD; exec psql -Xq -v ON_ERROR_STOP=1 -U postgres -d postgres -f /proof/setup.sql' >"$proof/sql.log" 2>&1
printf 'PGPASSWORD=%s\n' "$(<"$proof/postgres/client")" >"$proof/app.env"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$proof/tls/tls.key" -out "$proof/tls/tls.pem" \
    -days 1 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' >/dev/null 2>&1
mv "$proof/rss-smoke.py" "$proof/tls/test.py"
chown 10000:10000 "$proof"/tls/*
podman run --rm --network="container:$pg" --pull=never --read-only --cap-drop=all --security-opt=no-new-privileges \
    --image-volume=ignore --memory=160m --pids-limit=128 --env-file="$proof/app.env" \
    -e PGHOST=postgres -e PGHOSTADDR=127.0.0.1 -e PGDATABASE=rss -e PGUSER=rss \
    -e PGSSLMODE=verify-full -e PGSSLROOTCERT=/run/secrets/postgres-ca.pem \
    -v "$proof/rss-inputs:/run/secrets:rw,rprivate" -v "$proof/tls:/proof:ro,rprivate" \
    -v "$site/volumes/mastodon-rss-state:/var/lib/p0-rss:rw,rprivate" \
    --entrypoint=/usr/local/bin/python3 "$image" -I /proof/test.py >"$proof/rss.log" 2>&1
grep -q '^PASS: real TLS client / fixture API,' "$proof/rss.log"
podman stop -t 60 "$pg" >/dev/null
trap - EXIT
if [[ ${1:-} == --ca-fixture ]]; then
    status=0
    podman container exists "$pg" || status=$?
    [[ $status == 1 ]]
    exit 0
fi
[[ -z $(podman ps -q) ]]
printf 'P0-KOPIA-RSS PASS\n'

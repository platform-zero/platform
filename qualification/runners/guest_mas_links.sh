#!/bin/bash
# Transient disposable observer credential, not an installed service/HTTP route.
# Only called by the reviewed MAS K/Y relay once the browser has exited. No caller
# operands, login lookup, dump of the realm, raw tokens, hashes or password fields.
set +ax
set -euo pipefail
umask 077
export LC_ALL=C
[[ $# == 0 && $EUID == 0 && $(/usr/libexec/p0/site-commission value /var/lib/p0 mas-roster) == enrolled ]]
subs=()
for role in member-a member-b nonmember; do
    f=/var/lib/p0/site-render/slots/mas-$role-sub
    [[ ! -L $f && -f $f && $(stat -c '%u:%g:%a:%h:%s' "$f") == 0:0:400:1:32 ]]
    h=$(od -An -tx1 -v -N16 "$f" | tr -d '[:space:]'); [[ $h =~ ^[a-f0-9]{32}$ ]]
    printf -v sub '%s-%s-4%s-%x%s-%s' "${h:0:8}" "${h:8:4}" "${h:13:3}" "$(( (16#${h:16:1} & 3) | 8 ))" "${h:17:3}" "${h:20:12}"
    subs+=("$sub")
done
# Use the two original non-superuser application DB roles, never a bootstrap
# administrator. Only connect to the pinned local Postgres daemon over TLS. The
# CA copy is public and lives only in the client's tmpfs, never on P0SITE.
project() (
    case $1 in keycloak) slot=keycloak-runtime;; mas) slot=postgres-mas;; *) exit 1;; esac
    local f=/var/lib/p0/site-render/slots/$slot db=$1; shift
    [[ ! -L $f && -f $f && $(stat -c '%u:%g:%a:%h:%s' "$f") == 0:0:400:1:32 ]]
    PGPASSWORD=$(od -An -v -tx1 "$f" | tr -d '[:space:]'); [[ $PGPASSWORD =~ ^[a-f0-9]{64}$ ]]
    PROJECT_CA=$(</var/lib/p0/inputs/postgres-ca.pem); export PROJECT_CA PGPASSWORD
    timeout 10 podman --remote=false exec -i --user 999 --env PGPASSWORD --env PROJECT_CA \
        --env PGHOST=postgres --env PGHOSTADDR=127.0.0.1 --env PGSSLMODE=verify-full \
        --env PGOPTIONS=-cdefault_transaction_read_only=on p0v3-vm-postgres /bin/sh -ec '
        umask 077; PGSSLROOTCERT=$(mktemp /dev/shm/project-ca.XXXXXXXX); export PGSSLROOTCERT
        trap '\''rm -f -- "$PGSSLROOTCERT"'\'' EXIT; printf "%s\n" "$PROJECT_CA" > "$PGSSLROOTCERT"
        psql -XqwAt -v ON_ERROR_STOP=1 "$@"' sh -F $'\t' -U "$db" -d "$db" "$@"
)
project keycloak -v a="${subs[0]}" -v b="${subs[1]}" -v c="${subs[2]}" <<'SQL'
SELECT 'I',u.id,u.username,u.email,u.enabled,u.email_verified,
 (SELECT count(*) FROM user_required_action a WHERE a.user_id=u.id),
 (SELECT count(*) FROM credential c WHERE c.user_id=u.id AND c.type='password'),
 (SELECT count(*) FROM credential c WHERE c.user_id=u.id AND c.type='otp')
FROM user_entity u JOIN realm r ON r.id=u.realm_id WHERE r.name='p0v3' AND u.id IN (:'a',:'b',:'c') ORDER BY u.id;
SQL
project mas <<'SQL'
SELECT 'M',u.username,l.subject,l.upstream_oauth_provider_id::text,u.user_id::text,u.can_request_admin
FROM users u LEFT JOIN upstream_oauth_links l ON l.user_id=u.user_id ORDER BY u.username LIMIT 3;
SQL

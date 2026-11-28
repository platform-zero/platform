#!/bin/bash
# Test-only SMBIOS observer. The release initializes the site and starts its own units.
set -Eeuo pipefail
umask 077
trap 'printf "Canonical observer failed at line %s (status %s)\n" "$LINENO" "$?" >&2' ERR

phase=$1
site=/var/lib/p0
caddy=p0v3-vm-caddy
valkey=p0v3-vm-valkey
original_key=p0:canonical:original
restore_key=p0:canonical:restore-only
case $phase in
    source-write|source-reboot|restore-write|restore-reboot) ;;
    *) exit 2 ;;
esac
mountpoint -q "$site"
for nic in /sys/class/net/*; do
    [[ ! -e "$nic/device" ]] # Container bridges/veth are allowed; hardware NICs are not.
done

http() {
    local raw
    # Expand positional arguments inside the selected container network namespace.
    # shellcheck disable=SC2016
    raw=$(timeout -k 1 4 nsenter --net="/proc/$caddy_pid/ns/net" /bin/bash -ec '
        exec 5<>"/dev/tcp/127.0.0.1/$1"
        printf "GET %s HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n" "$2" >&5
        tr -d "\r" <&5
    ' bash "$1" "$2") || return 1
    [[ $raw == $'HTTP/1.0 200 OK\n'* || $raw == $'HTTP/1.1 200 OK\n'* ]] || return 1
    [[ $raw == *$'\n\n'* ]] || return 1
    printf '%s' "${raw#*$'\n\n'}"
}

ctr() { timeout -k 1 4 podman exec "$valkey" "$@"; }
health_ping() {
    # Expand the graph-declared environment input inside the container.
    # shellcheck disable=SC2016
    ctr /bin/sh -ec 'export VALKEYCLI_AUTH="$VALKEY_HEALTH_PASSWORD"; exec valkey-cli --raw --user health -h 127.0.0.1 PING'
}

ready() {
    timeout -k 1 4 systemctl is-active --quiet "$caddy.service" || return 1
    timeout -k 1 4 systemctl is-active --quiet "$valkey.service" || return 1
    caddy_pid=$(timeout -k 1 4 podman inspect --format '{{.State.Pid}}' "$caddy") || return 1
    [[ $caddy_pid =~ ^[1-9][0-9]*$ ]] || return 1
    [[ $(http 8080 /) == 'P0 canonical slice' ]] || return 1
    [[ $(health_ping) == PONG ]]
}
# The observer has 60 seconds total; leave time for diagnostics and assertions.
deadline=$((SECONDS + 25))
until ready 2>/dev/null; do
    if (( SECONDS >= deadline )); then
        for svc in "$caddy" "$valkey"; do
            timeout -k 1 4 systemctl show -p Id -p ActiveState -p SubState -p Result "$svc.service" >&2 || :
        done
        false
    fi
    sleep 1
done
admin=$(http 2019 /config/)
[[ $admin == \{*\} ]]
for svc in "$caddy" "$valkey"; do
    ports=$(timeout -k 1 4 podman port "$svc")
    [[ -z $ports ]]
done

assert_input_mount() {
    local mounts
    mounts=$(timeout -k 1 4 podman inspect --format '{{range .Mounts}}{{println .Source .Destination .RW}}{{end}}' "$1")
    grep -Fxq -- "$site/inputs/$2 $3 false" <<<"$mounts"
}
assert_input_mount "$caddy" caddy.json /run/secrets/caddy.json
assert_input_mount "$valkey" valkey.conf /etc/valkey/valkey.conf
assert_input_mount "$valkey" valkey.acl /etc/valkey/users.acl

site_password() {
    local file=$1 name=$2 mode line value='' count=0
    mode=$(stat -c '%a' -- "$file")
    [[ -f $file && ! -L $file && $mode =~ ^[0-7]{3,4}$ ]]
    (( (8#$mode & 077) == 0 ))
    while IFS= read -r line || [[ -n $line ]]; do
        if [[ $line == "$name="* ]]; then
            value=${line#*=}
            count=$((count + 1))
        fi
    done < "$file"
    [[ $count == 1 && $value =~ ^[^[:space:]]+$ ]]
    printf '%s' "$value"
}
health_password=$(site_password "$site/inputs/valkey-health.env" VALKEY_HEALTH_PASSWORD)
app_password=$(site_password "$site/inputs/valkey-app.env" VALKEY_APP_PASSWORD)
[[ $app_password != "$health_password" ]]

cli() {
    local role=$1 password
    shift
    case $role in
        anonymous) ctr env -u VALKEYCLI_AUTH valkey-cli -h 127.0.0.1 "$@" ;;
        health|app)
            if [[ $role == health ]]; then password=$health_password; else password=$app_password; fi
            # Podman inherits the secret by name; never put passwords in command arguments or logs.
            VALKEYCLI_AUTH=$password timeout -k 1 4 podman exec --env VALKEYCLI_AUTH "$valkey" \
                valkey-cli -h 127.0.0.1 --user "$role" "$@"
            ;;
        *) return 2 ;;
    esac
}

deny() {
    local expected=$1 reply
    shift
    # CLI versions differ in exit status for server error replies.
    reply=$(cli "$@" 2>&1) || :
    [[ $reply == "$expected "* && $reply != *$'\n'* ]]
}
deny NOAUTH anonymous --raw PING
deny NOAUTH anonymous --raw GET "$original_key"
deny NOAUTH anonymous --raw SET p0:canonical:anonymous-denied forbidden
[[ $(cli health --raw PING) == PONG ]]
deny NOPERM health --raw GET "$original_key"
deny NOPERM health --raw SET p0:canonical:health-denied forbidden
deny NOPERM app --raw GET outside:canonical
deny NOPERM app --raw SET outside:canonical forbidden
deny NOPERM app --raw DEL p0:canonical:not-present
printf '%s\n' 'Canonical service checks: Caddy HTTP/admin on container loopback; Valkey ACL enforced; no published ports'

absent() { [[ $(cli app --no-raw GET "$1") == '(nil)' ]]; }
write_random() {
    local value
    absent "$1"
    value=$(od -An -N32 -v -tx1 /dev/urandom | tr -d '[:space:]')
    [[ $value =~ ^[0-9a-f]{64}$ ]]
    [[ $(cli app --raw SET "$1" "$value") == OK ]]
    [[ $(cli app --raw GET "$1") == "$value" ]]
}
witness() {
    local value
    value=$(cli app --raw GET "$1")
    [[ $value =~ ^[0-9a-f]{64}$ ]]
    printf '%s' "$value" | sha256sum | cut -d ' ' -f 1
}

if [[ $phase == source-write ]]; then
    write_random "$original_key"
else
    # Prove the native persistent data path is active, not just an in-memory restart test.
    aof=$(ctr find /data -type f -name '*.aof' -size +0c)
    [[ -n $aof ]]
fi
original=$(witness "$original_key")
isolated=absent
case $phase in
    source-write|source-reboot) absent "$restore_key" ;;
    restore-write) write_random "$restore_key"; isolated=$(witness "$restore_key") ;;
    restore-reboot) isolated=$(witness "$restore_key") ;;
esac
# The host waits for clean systemd shutdown, including Valkey's AOF flush and the site unmount.
printf 'P0-CANONICAL %s %s %s\n' "$phase" "$original" "$isolated"

#!/bin/bash
# Test-only observer loaded by QEMU SMBIOS credentials, never shipped in the root image.
set -euo pipefail
phase=$1
site=/var/lib/p0
mountpoint -q "$site"
for unit in p0-appliance p0-slice-caddy p0-slice-valkey; do
    systemctl is-active --quiet "$unit"
done
for service in caddy valkey; do
    [[ $(podman inspect --format '{{.State.Health.Status}}' "p0-slice-$service") == healthy ]]
done
[[ $(podman port p0-slice-caddy 8080/tcp) == '127.0.0.1:8080' ]]
[[ $(podman inspect --format '{{.HostConfig.NetworkMode}}' p0-slice-valkey) == none ]]
[[ -z $(podman port p0-slice-valkey) ]]
for iface in /sys/class/net/*; do
    [[ ${iface##*/} =~ ^(lo|podman[0-9]+|veth[a-zA-Z0-9]+)$ ]]
done
printf '%s\n' 'P0-COLD-HEALTH Caddy healthy/guest loopback; Valkey healthy/no network or published port'

active=$(<"$site/active")
[[ $active =~ ^[0-9a-f]{64}$ ]]
manifest=$site/bundles/$active/bundle.json
[[ $(sha256sum "$manifest" | cut -d ' ' -f 1) == "$active" ]]
sequence_field='"sequence"[[:space:]]*:[[:space:]]*([0-9]+)'
[[ $(<"$manifest") =~ $sequence_field ]]
sequence=${BASH_REMATCH[1]}
exec {fd}<>/dev/tcp/127.0.0.1/8080
printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' >&"$fd"
http=$(tr -d '\r' <&"$fd")
exec {fd}>&-
[[ $http == 'HTTP/1.1 200 OK'* ]]
body=${http##*$'\n'}
[[ $body =~ ^[a-zA-Z0-9\ ._-]{1,100}$ ]]

valkey() { podman exec p0-slice-valkey valkey-cli --raw "$@"; }
[[ $(valkey ping) == PONG ]]
write_random() {
    local value
    [[ $(valkey EXISTS "$1") == 0 ]]
    value=$(od -An -N64 -v -tx1 /dev/urandom | tr -d '[:space:]')
    [[ ${#value} == 128 ]]
    [[ $(printf '%s' "$value" | podman exec -i p0-slice-valkey valkey-cli --raw -x SET "$1") == OK ]]
    # AOF is configured everysec. The VM also goes through normal systemd shutdown.
    sleep 2
}
get_digest() {
    [[ $(valkey STRLEN "$1") == 128 ]] || return 1
    # Only emit the digest, never the actual random value (not even in a command argument).
    valkey GET "$1" | tr -d '\n' | sha256sum | cut -d ' ' -f 1
}
if [[ $phase == source ]]; then write_random p0-cold-original; fi
original=$(get_digest p0-cold-original)
restored=absent
case $phase in
    source|observe) [[ $(valkey EXISTS p0-cold-restored) == 0 ]] ;;
    mutate) write_random p0-cold-restored; restored=$(get_digest p0-cold-restored) ;;
    reboot) restored=$(get_digest p0-cold-restored) ;;
    *) exit 2 ;;
esac
sync -f "$site"
printf 'P0-COLD %s %s %s %s %s %s %s\n' "$phase" "$(<"$site/site-id")" "$active" "$sequence" "$original" "$restored" "$body"

#!/usr/bin/env bash
# ExecStartPost keeps the service in activating state until its native probe
# succeeds. No published ports or host engine sockets are used.
set -euo pipefail
[[ $# -ge 3 && $1 =~ ^p0v3-vm-[a-z][a-z0-9-]{0,39}$ ]] || exit 2
unit=$1 mode=$2; shift 2
case $mode in
    exec) : ;;
    http) [[ $# == 2 && $1 =~ ^[0-9]{1,5}$ && $2 =~ ^/[a-zA-Z0-9/_.-]*$ ]] || exit 2 ;;
    *) exit 2 ;;
esac
SECONDS=0
while ((SECONDS < 180)); do
    if [[ $mode == exec ]]; then
        if timeout 5 podman exec "$unit" "$@" >/dev/null 2>&1; then exit 0; fi
    else
        addresses=$(timeout 5 podman inspect --type container --format '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}' "$unit" 2>/dev/null) || addresses=
        while read -r ip; do
            [[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || continue
            # Positional parameters expand in the bounded child probe.
            # shellcheck disable=SC2016
            if timeout 4 bash -c '
                exec 3<>"/dev/tcp/$1/$2"
                printf "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" "$3" "$1" >&3
                read -r status <&3 && [[ $status =~ ^HTTP/1\.[01]\ 200([[:space:]]|$) ]]
            ' probe "$ip" "$@" 2>/dev/null; then exit 0; fi
        done <<<"$addresses"
    fi
    sleep 2
done
printf 'p0 readiness timed out: %s\n' "$unit" >&2
exit 1

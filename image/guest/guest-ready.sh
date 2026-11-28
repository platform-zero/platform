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
absent=0
first=yes
while ((SECONDS < 180)); do
    if [[ $mode == exec && $unit == p0v3-vm-valkey ]]; then
        # Distinguish waiting to enter the container from the real probe rejecting.
        # Only our fixed stage markers reach the parent; never capture CLI replies,
        # passwords, probe argv or engine stderr. Keep the same command and deadline.
        start=$SECONDS
        rc=0
        marker=$(timeout 5 podman exec "$unit" /bin/sh -c '
            printf "entered\n"
            if "$@" >/dev/null 2>&1; then printf "passed\n"; else printf "rejected\n"; exit 1; fi
        ' probe "$@" 2>/dev/null) || rc=$?
        if [[ $marker == $'entered\npassed' && $rc == 0 ]]; then exit 0; fi
        if [[ $first == yes ]]; then
            case "$rc:$marker" in
                124:) result=deadline-before-entry;;
                124:entered|124:$'entered\npassed'|124:$'entered\nrejected') result=deadline-after-entry;;
                1:$'entered\nrejected') result=native-probe-rejected;;
                *) result=engine-or-exec-error;;
            esac
            printf 'p0 valkey first-probe %s %ds\n' "$result" "$((SECONDS-start))" >&2
            first=no
        fi
    elif [[ $mode == exec ]]; then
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
    # ExecStartPost is watching this particular Quadlet start, not a replacement. A dead or
    # auto-removed container cannot become ready. Never emit native stderr, DSNs or probe argv.
    state=$(timeout 5 podman inspect --type container --format '{{.State.Status}} {{.State.ExitCode}}' "$unit" 2>/dev/null) || state=''
    if [[ $state =~ ^(exited|stopped|dead)\ ([0-9]{1,3})$ ]]; then
        printf 'p0 readiness: %s exited before its native probe (exit %s)\n' "$unit" "${BASH_REMATCH[2]}" >&2; exit 1
    fi
    status=0
    if [[ -z $state ]]; then timeout 5 podman container exists "$unit" >/dev/null 2>&1 || status=$?; fi
    if (( status == 1 )); then
        ((absent+=1))
        if (( absent >= 3 )); then printf 'p0 readiness: %s removed before its native probe\n' "$unit" >&2; exit 1; fi
    else absent=0; fi
    sleep 2
done
printf 'p0 readiness timed out: %s\n' "$unit" >&2
exit 1

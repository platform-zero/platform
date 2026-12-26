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
# Between container creation and a successful native probe there is no
# intermediate verified progress. One external watchdog spans the entire
# loop (including a blocked engine or native call). Never replay a timed-out
# call, and never turn recurring inspect successes into progress.
if [[ ${P0_READY_CHILD:-} != supervised ]]; then
    rc=0
    P0_READY_CHILD=supervised timeout -k 10 600 /bin/bash "$0" "$unit" "$mode" "$@" || rc=$?
    if ((rc == 124 || rc == 137)); then
        printf 'p0 readiness timed out: %s\n' "$unit" >&2
    fi
    exit "$rc"
fi
unset P0_READY_CHILD
# Only fixed numeric metadata enters the diagnostic channel; native stdout,
# stderr and argv are never forwarded. No diagnostic reply is required.
# Count attempts before checking the receiver. A lost begin/result pair
# must be visible on the next attempt even if the socket was absent.
trace_ordinal=0
trace() {
    trace_ordinal=$((trace_ordinal+1))
    [[ -S /run/p0-flight.sock ]] || return 0
    /usr/bin/python3 -IB - "$unit" "$1" "$2" "$SECONDS" "$trace_ordinal" 2>/dev/null <<'PY' || :
import hashlib,json,socket,sys,time
unit=int.from_bytes(hashlib.sha256((sys.argv[1]+'.service').encode()).digest()[:7],'big')
now=time.monotonic_ns()
with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
    sock.setblocking(False)
    sock.sendto(json.dumps([now,1,now,14,unit,*map(int,sys.argv[2:])]).encode(),'/run/p0-flight.sock')
PY
}
SECONDS=0
absent=0
first=yes
while :; do
    trace 1 0
    if [[ $mode == exec && $unit == p0v3-vm-valkey ]]; then
        # Distinguish waiting to enter the container from the real probe rejecting.
        # Only our fixed stage markers reach the parent; never capture CLI replies,
        # passwords, probe argv or engine stderr. Keep the exact native command.
        start=$SECONDS
        rc=0
        marker=$(podman exec "$unit" /bin/sh -c '
            printf "entered\n"
            if "$@" >/dev/null 2>&1; then printf "passed\n"; else printf "rejected\n"; exit 1; fi
        ' probe "$@" 2>/dev/null) || rc=$?
        trace 2 "$rc"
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
        rc=0
        podman exec "$unit" "$@" >/dev/null 2>&1 || rc=$?
        trace 2 "$rc"
        if ((rc == 0)); then exit 0; fi
    else
        addresses=$(podman inspect --type container --format '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}' "$unit" 2>/dev/null) || addresses=
        while read -r ip; do
            [[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || continue
            # Positional parameters expand in the supervised child probe.
            # shellcheck disable=SC2016
            if bash -c '
                exec 3<>"/dev/tcp/$1/$2"
                printf "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" "$3" "$1" >&3
                read -r status <&3 && [[ $status =~ ^HTTP/1\.[01]\ 200([[:space:]]|$) ]]
            ' probe "$ip" "$@" 2>/dev/null; then trace 3 0; exit 0; fi
        done <<<"$addresses"
        trace 3 1
    fi
    # ExecStartPost is watching this particular Quadlet start, not a replacement. A dead or
    # auto-removed container cannot become ready. Never emit native stderr, DSNs or probe argv.
    state=$(podman inspect --type container --format '{{.State.Status}} {{.State.ExitCode}}' "$unit" 2>/dev/null) || state=''
    if [[ $state =~ ^(exited|stopped|dead)\ ([0-9]{1,3})$ ]]; then
        printf 'p0 readiness: %s exited before its native probe (exit %s)\n' "$unit" "${BASH_REMATCH[2]}" >&2; exit 1
    fi
    status=0
    if [[ -z $state ]]; then podman container exists "$unit" >/dev/null 2>&1 || status=$?; fi
    if (( status == 1 )); then
        ((absent+=1))
        if (( absent >= 3 )); then printf 'p0 readiness: %s removed before its native probe\n' "$unit" >&2; exit 1; fi
    else absent=0; fi
    sleep 2
done

#!/bin/bash
# Offline only. All on-disk writes are under the supplied private scratch.
set -euo pipefail
umask 077
ulimit -c 0
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
[[ $# == 4 && $EUID != 0 ]]
scratch=$(realpath -e -- "$1")
mode=$(stat -c '%u:%a' -- "$scratch")
[[ $mode == "$UID:700" || $mode == "$UID:2700" ]]
work=$(mktemp -d -- "$scratch/t.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
chmod 00700 "$work"
mkdir -m 0700 "$work/tmp" "$work/run"
unshare -Urnmpf --mount-proc --kill-child --propagation private /bin/bash -eu -c '
    work=$1; here=$2; shift 2
    ip link set lo up
    [[ $(ip -o link show | wc -l) == 1 && -z $(ip route show) ]]
    printf "443\n" > /proc/sys/net/ipv4/ip_unprivileged_port_start
    mount --bind "$work/tmp" /tmp
    mount --bind "$work/run" /run
    cd "$here"
    exec unshare -U --map-user=1000 --map-group=1000 setpriv --no-new-privs -- \
        env -i PATH=/usr/bin:/bin LANG=C.UTF-8 HOME=/tmp TMPDIR=/tmp /bin/bash -eu -c '\''
            bash -n ../private-browser-transport.sh
            python3 -B ../test-private-browser-lifecycle.py
            python3 -B ../test-private-browser-transport.py "$1" --browser "$2" --playwright "$3"
            python3 -B test-integration.py
            python3 -B e2e.py "$2" "$3" "$4"
        '\'' -- "$work" "$@"
' -- "$work" "$here" "$2" "$3" "$4"

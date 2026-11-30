#!/bin/bash
# Explicit component slot required. No network, host daemon, sudo or appliance.
set -euo pipefail
umask 077
ulimit -c 0
[[ $# == 2 && $EUID != 0 ]]
bundle=$(realpath -e -- "$1"); pw=$(realpath -e -- "$2"); outer=$(readlink /proc/self/ns/net)
script=$(realpath -- "$(dirname -- "$0")/component.py")
# All jails, materialized inputs, mail and browser state live under private
# tmpfs mounts; exiting the pid namespace ends all descendants, even on stop.
if ! timeout -k 10 1100 unshare -r --map-auto -nmpif --mount-proc --kill-child --propagation private \
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \
    /usr/bin/python3 -IB "$script" "$bundle" "$pw" "$outer" 2>/dev/null; then
    echo 'STOP: native component did not complete' >&2; exit 1
fi

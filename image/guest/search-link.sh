#!/bin/bash
# Never bind in the appliance namespace. No caller-supplied target or device.
set -euo pipefail
pid=$(/usr/bin/podman --remote=false inspect --type container --format '{{.State.Pid}}' p0v3-vm-searxng)
[[ $pid =~ ^[1-9][0-9]+$ && ! /proc/$pid/ns/net -ef /proc/self/ns/net ]]
[[ -c /dev/virtio-ports/net.p0.search ]]
args=()
if [[ -n ${CREDENTIALS_DIRECTORY:-} && -f $CREDENTIALS_DIRECTORY/p0-ca-search ]]; then
    [[ $(<"$CREDENTIALS_DIRECTORY/p0-ca-search") == 'workplace.searxng.real-search upstream-web-v2' &&
       $(<"$CREDENTIALS_DIRECTORY/p0-ca-disposable") == fresh-v1 ]]
    cmp /run/p0-ca-first-boot /var/lib/p0/site-id
    for nic in /sys/class/net/*; do [[ ! -e $nic/device ]]; done
    mkdir -m0700 /run/p0-ca-search
    chown 65534:p0-ca /run/p0-ca-search
    chmod 2750 /run/p0-ca-search
    args=(--witness /run/p0-ca-search/search-counts.json)
fi
exec 3<>/dev/virtio-ports/net.p0.search
exec /usr/bin/nsenter --net="/proc/$pid/ns/net" \
    /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups --bounding-set=-all --no-new-privs \
    /usr/bin/python3 -IB /usr/libexec/p0/search_link.py --guest "${args[@]}"

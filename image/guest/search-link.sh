#!/bin/bash
# Never bind in the appliance namespace. No caller-supplied target or device.
set -euo pipefail
pid=$(/usr/bin/podman --remote=false inspect --type container --format '{{.State.Pid}}' p0v3-vm-searxng)
[[ $pid =~ ^[1-9][0-9]+$ && ! /proc/$pid/ns/net -ef /proc/self/ns/net ]]
[[ -c /dev/virtio-ports/net.p0.search ]]
exec 3<>/dev/virtio-ports/net.p0.search
exec /usr/bin/nsenter --net="/proc/$pid/ns/net" \
    /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups --bounding-set=-all --no-new-privs \
    /usr/bin/python3 -IB /usr/libexec/p0/search_link.py --guest

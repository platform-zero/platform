#!/bin/bash
# Create a NEW unprivileged user/network namespace with only lo. There is no
# external peer, gateway, DNS or forwarding. The ordinary offline-aware web app
# needs a live local link even when the whole site is on loopback forwards.
set -eu
umask 077
[[ $UID != 0 && ( ( -f $1 && $1 == /* ) || ( $# == 2 && $1 == --local-link ) ) ]] || exit 2
if [[ $# == 1 ]]; then
    exec unshare --user --map-current-user --net --keep-caps -- bash "$0" "$1" "$(readlink /proc/self/ns/net)"
fi
[[ $# == 2 && $(readlink /proc/self/ns/net) != "$2" ]] || exit 2
[[ $(ip -o link show | awk '{print $2}') == lo: ]] || exit 2
ip link set lo up
ip link add client type veth peer name localpeer
for dev in client localpeer; do ip link set dev "$dev" addrgenmode none; ip link set "$dev" up; done
ip address add 192.0.2.6/30 dev client noprefixroute
[[ -z $(ip -4 route show) && -z $(ip -6 route show) ]] || exit 2
if [[ $1 == --local-link ]]; then exit 0; fi
exec setpriv --no-new-privs --inh-caps=-all --ambient-caps=-all python3 -IB "$(dirname "$0")/native.py" donetick "$1"

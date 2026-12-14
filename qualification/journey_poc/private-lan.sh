#!/bin/bash
# Invoke under sudo unshare -n; the browser, VM and runner run as the operator.
set -euo pipefail
[[ $EUID == 0 && ${SUDO_UID:?} != 0 && -n ${SUDO_GID:?} ]]
[[ $(ip -o link show | cut -d: -f2) == ' lo' ]]
ip link set lo up
case ${1:-} in
  integrated-sso)
    ip tuntap add dev rtcpeer mode tap user "$SUDO_UID"
    ip addr add 172.31.251.1/30 dev rtcpeer
    ip link set rtcpeer up;;
  small-direct)
    # No RTC tap is consumed by the small VM. An unconnected tap has no
    # carrier and Chromium treats the reachable loopback server as offline.
    ip link add dev private0 type dummy
    ip addr add 192.0.2.1/32 dev private0
    ip link set private0 up;;
  *) exit 2;;
esac
HOME=$(getent passwd "$SUDO_UID" | cut -d: -f6)
export HOME PATH=/usr/local/bin:/usr/bin:/usr/sbin
exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --init-groups -- /usr/bin/python3 -IBu "$(dirname -- "$0")/run.py" "$@"

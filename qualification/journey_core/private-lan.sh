#!/bin/bash
# Single disposable fixture. Never run as root or change host networking.
set -euCo pipefail
umask 077
ulimit -c 0
[[ $UID != 0 && -z ${SSLKEYLOGFILE:-} && ( ${1:-} == integrated-sso || ${1:-} == small-direct ) ]]
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
exec env -i HOME="$HOME" USER="$(id -un)" LANG=C.UTF-8 PATH=/usr/local/bin:/usr/bin:/usr/sbin:/bin \
  setpriv --no-new-privs unshare --user --map-current-user --keep-caps --net -- bash -euc '
    [[ $(ip -o link show | cut -d: -f2) == " lo" && $(stat -Lc %i /proc/self/ns/net) != "$1" ]]
    shift
    ip link set lo up
    case "$3" in
      integrated-sso)
        ip tuntap add dev rtcpeer mode tap user "$UID"
        ip addr add 172.31.251.1/30 dev rtcpeer
        ip link set rtcpeer up
        sysctl -qw net.ipv4.ip_unprivileged_port_start=53;;
      small-direct)
        # An unconnected tap has no carrier; Chromium would report offline.
        ip link add dev private0 type dummy
        ip addr add 192.0.2.1/32 dev private0
        ip link set private0 up;;
      *) exit 2;;
    esac
    exec setpriv --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all \
      "$1" -IBu "${@:2}"
  ' private "$(stat -Lc %i /proc/self/ns/net)" /usr/bin/python3 "$here/returning.py" "$@"

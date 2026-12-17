#!/bin/bash
# Fresh VM only. No host ports, no routable network, no external browser or user directory.
set -euCo pipefail
umask 077
[[ $UID != 0 && ( $# == 7 || ( $# == 8 && ${8-} == --soak-72h ) ) ]]
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
exec env -i HOME="$HOME" USER="$(id -un)" LANG=C.UTF-8 PATH=/usr/sbin:/usr/bin:/bin \
  setpriv --no-new-privs unshare --user --map-current-user --mount --keep-caps --propagation private --net -- bash -euc '
    mount -t tmpfs -o mode=700,size=512M tmpfs /tmp
    ip link set lo up
    exec setpriv --no-new-privs --bounding-set=-all --ambient-caps=-all --inh-caps=-all python3 -IBu "$@"
  ' -- "$here/run_trial.py" "$@"

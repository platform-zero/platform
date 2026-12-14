#!/bin/bash
# Offline alternate-domain control ONLY. Create a private network and mount
# namespace first: sudo unshare -nm --propagation private bash "$0"
set -euo pipefail
umask 077
export PATH=/usr/local/bin:/usr/bin:/usr/sbin
[[ $EUID == 0 && ${SUDO_UID:?} != 0 && -n ${SUDO_GID:?} ]]
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
[[ $(findmnt -n -o PROPAGATION -T /etc/resolv.conf) == private ]]
[[ $(ip -o link show | cut -d: -f2) == ' lo' ]]
root=$(dirname "$(realpath "$0")")
work=$(mktemp -d /dev/shm/p0-dns-test.XXXXXXXX)
cleanup(){
    if [[ -n ${server:-} ]]; then kill "$server" 2>/dev/null || :; wait "$server" || :; fi
    if mountpoint -q /etc/resolv.conf && [[ /etc/resolv.conf -ef $work/resolv.conf ]]; then umount /etc/resolv.conf; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
ip link set lo up
ip link add dev private0 type dummy
ip addr add 192.0.2.7/32 dev private0
ip link set private0 up
printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1\n' > "$work/resolv.conf"
chmod 644 "$work/resolv.conf"
mount --bind "$work/resolv.conf" /etc/resolv.conf
# This authority set is independent of the application endpoint builder.
dnsmasq --keep-in-foreground --conf-file=/dev/null --no-hosts --no-resolv --pid-file= \
    --listen-address=127.0.0.1 --bind-interfaces \
    --host-record=files.journey.test,office.journey.test,192.0.2.7 &
server=$!
chmod 711 "$work"
install -o "$SUDO_UID" -g "$SUDO_GID" -m 700 -d "$work/client"
for _ in {1..30}; do
    kill -0 "$server"
    if getent ahostsv4 files.journey.test >/dev/null; then break; fi
    sleep .1
done
setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --init-groups -- env -i \
    HOME="$work/client" PATH="$PATH" PW_JOURNEY_SITE=isolated-test \
    python3 -IB "$root/resolver_contract.py"

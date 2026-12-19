#!/bin/bash
# Injected only by the check runner. /dev/vdc is a read-only test payload, not a site.
set -euo pipefail
umask 077
exec 3<>/dev/ttyS1
stty -F /dev/ttyS1 raw -echo
printf '\n' >&3
trap 'printf "CHECK-ERROR observer-%d\n" "$LINENO" >&3' ERR
[[ $1 == services || $1 == workplace ]]
if [[ $1 == services ]]; then
    mountpoint -q /var/lib/p0
    [[ ! -e /var/lib/p0/site-id && ! -e /var/lib/p0/volumes ]]
    [[ $(systemctl show -p ExecStart --value p0-site-prepare.service) == *'argv[]=/usr/bin/sleep 3600 ;'* ]]
else
    mountpoint -q /work
    [[ -f /usr/share/workplace/base.oci ]]
fi
mkdir /run/p0-check
mount -t tmpfs -o size=4G,nodev,nosuid,mode=0755 tmpfs /run/p0-check
cd /run/p0-check
head -c "$2" /dev/vdc > input.tar
printf '%s  input.tar\n' "$3" | sha256sum --check --status
mkdir -m 755 src
(umask 022; tar -xf input.tar -C src --no-same-owner --same-permissions)
export CONTAINERS_STORAGE_CONF=$PWD/storage.conf
printf '[storage]\ndriver="overlay"\nrunroot="%s/run"\ngraphroot="%s/graph"\n' "$PWD" "$PWD" > storage.conf
[[ $(podman info --format '{{.Store.GraphRoot}} {{.Store.RunRoot}}') == "$PWD/graph $PWD/run" ]]
python3 -IB src/checks/in_guest.py "$1" "$3" >&3
sleep 2

#!/bin/bash
# Isolated OS upgrade witness, never run on an installed site.
set -euEo pipefail
umask 077
[[ $EUID == 0 && ${P0_OBSERVER_UART:-} == 1 && $2 =~ ^(install|restart|replace)$ && $3 =~ ^[0-9a-f]{64}$ ]]
stty -F /dev/ttyS1 115200 raw -echo clocal -crtscts
exec 3>/dev/ttyS1
phase=$2
trap 'printf "P0-UPDATE %s failed %s\n" "$phase" "$LINENO" >&3' ERR
for nic in /sys/class/net/*; do [[ ! -e $nic/device ]]; done
[[ $(systemd-detect-virt --vm) == kvm ]]
case $1 in
    services) data=/var/lib/p0; label=P0SITE; test -x /usr/libexec/p0/prepare-site ;;
    workplace) data=/work; label=P0WORK; test -x /usr/local/bin/worklane ;;
    *) exit 1 ;;
esac
findmnt -rn -M / -S LABEL=P0ROOT -t ext4 -O rw >/dev/null
findmnt -rn -M "$data" -S LABEL="$label" -t ext4 -O rw >/dev/null
[[ $(stat -c%d /) != "$(stat -c%d "$data")" ]]
[[ $(blockdev --getro /dev/vdc) == 1 && $(blockdev --getsize64 /dev/vdc) == 10240 ]]
[[ $(sha256sum </dev/vdc) == "$3  -" ]]
record=$data/.update-test
if [[ $phase == install ]]; then
    [[ ! -e $record && ! -L $record && ! -e /usr/bin/p0-update-probe ]]
    [[ $(find "$data" -mindepth 1 -maxdepth 1 ! -name lost+found -print -quit) == '' ]]
    mkdir "$record"
    cp /etc/machine-id /proc/sys/kernel/random/boot_id "$record/"
    cd "$(mktemp -d /run/update.XXXXXXXX)"
    tar -xf /dev/vdc 1.deb 2.deb
    for version in 1 2; do
        dpkg --install "$version.deb"
        [[ $(p0-update-probe) == "$version" ]]
        [[ $(dpkg-query -W -f='${Version}' p0-update-probe) == "$version" ]]
    done
elif [[ $phase == restart ]]; then
    cmp "$record/machine-id" /etc/machine-id
    [[ $(<"$record/boot_id") != "$(</proc/sys/kernel/random/boot_id)" ]]
    [[ $(p0-update-probe) == 2 && $(dpkg-query -W -f='${Version}' p0-update-probe) == 2 ]]
    printf 'restarted\n' > "$record/state"
else
    [[ $(<"$record/state") == restarted && ! -e /usr/bin/p0-update-probe ]]
    [[ $(<"$record/machine-id") != "$(</etc/machine-id)" ]]
    if dpkg-query -W p0-update-probe; then false; fi
fi
# The host immediately presses the virtual power button on receipt. Wait
# for its consumer even on a fast reboot with the OS already provisioned.
systemctl start systemd-logind.service
udevadm settle --timeout=15
systemctl is-active --quiet systemd-logind.service
sync
printf 'P0-UPDATE %s passed\n' "$phase" >&3

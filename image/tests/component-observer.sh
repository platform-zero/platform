#!/bin/bash
# Runs on a disposable helper root. Its data disk is blank; the installed
# site's data disk is never connected during offline maintenance.
set -euEo pipefail
umask 077
[[ $1 == services && $2 =~ ^[a-f0-9]{64}$ && $3 =~ ^[a-f0-9]{64}$ && ${P0_OBSERVER_UART:-} == 1 && $EUID == 0 ]]
stty -F /dev/ttyS1 115200 raw -echo clocal -crtscts
exec 3>/dev/ttyS1
trap 'printf "P0-PATCH failed %s\n" "$LINENO" >&3' ERR
for dev in /sys/class/net/*; do [[ ! -e $dev/device ]]; done
systemctl start systemd-logind.service
mountpoint -q /var/lib/p0
[[ -z $(find /var/lib/p0 -mindepth 1 -maxdepth 1 ! -name lost+found -print -quit) ]]
[[ $(blockdev --getro /dev/vdc) == 1 && $(sha256sum </dev/vdc) == "$2  -" ]]
cd "$(mktemp -d /root/patch.XXXXXXXX)"
tar -xf /dev/vdc skopeo update-component.py caddy.oci
export PATH=$PWD:$PATH
./skopeo --version >/dev/null
[[ ! -e /dev/sda ]]
printf 'P0-PATCH attach\n' >&3
for _ in {1..30}; do [[ ! -b /dev/sda2 ]] || break; sleep 1; done
udevadm settle --timeout=15
[[ -b /dev/sda2 && $(lsblk -dn -o SERIAL /dev/sda) == p0-offline-os ]]
[[ $(blkid -s LABEL -o value /dev/sda2) == P0ROOT ]]
mkdir /mnt/target
mount -t ext4 -o rw,nodev,nosuid,noexec /dev/sda2 /mnt/target
[[ $(stat -c%d /mnt/target) != "$(stat -c%d /)" ]]
python3 -IB update-component.py /mnt/target caddy "$PWD/caddy.oci" --pin "$3" \
    --previous 3067cc4e02c091399edbd5d65f85a3ff4d511574aecadb47f280c3761e68852e \
    --replacement 5813f7eb9b94fac4970f9f576695fe1ed1d53d41586fd3eaa350caf7c4627d9c
umount /mnt/target
e2fsck -fn /dev/sda2
printf 'P0-PATCH passed\n' >&3

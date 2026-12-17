#!/usr/bin/env bash
# Inputs must be trusted and frozen. Output is a new, standalone, site-neutral guest.
set -euo pipefail
[[ $# == 4 && ! -e $4 && ! -L $4 ]] || { echo 'usage: build-vm.sh BASE.tar LANE_DIR EPOCH NEW.qcow2' >&2; exit 2; }
if (( EUID != 0 )); then
    exec fakeroot -- bash "$0" "$@"
fi
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022
here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
work=$(mktemp -d --tmpdir="$(dirname "$4")" .workplace.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir "$root" "$work/live"
tar --numeric-owner --same-permissions --xattrs -C "$root" -xf "$1"
rm -f "$root"/etc/ssh/ssh_host_* "$root/etc/machine-id" "$root/var/lib/dbus/machine-id" "$root/etc/resolv.conf" "$root/var/lib/systemd/random-seed"
: >"$root/etc/machine-id"
: >"$root/etc/resolv.conf"
printf '127.0.0.1 localhost\n127.0.1.1 workplace\n::1 localhost\n' >"$root/etc/hosts"
echo workplace >"$root/etc/hostname"
mkdir -p "$root"/{work,usr/share/workplace,etc/systemd/user/default.target.wants,etc/systemd/system/ssh.service.d,etc/systemd/system/user-.slice.d}
install -m 644 "$2/base.oci" "$root/usr/share/workplace/"
if [[ -f $2/dev.oci ]]; then install -m 644 "$2/dev.oci" "$root/usr/share/workplace/"; fi
install -D -m 755 "$here/worklane" "$root/usr/local/bin/worklane"
install -D -m 755 "$here/guest/accounts.py" "$root/usr/local/lib/workplace/accounts.py"
install -m 644 "$here/guest/health.py" "$here/guest/projection.py" "$here/guest/replacement.py" "$here/actor.py" "$here/guest/admission.py" "$root/usr/local/lib/workplace/"
install -m 700 "$here/guest/workload.py" "$here/guest/provider.py" "$here/guest/enroll.py" "$here/guest/network.py" "$here/guest/peer" "$root/usr/local/lib/workplace/"
install -D -m 755 "$repo/qualification/full_stack/elastic_guest.py" "$root/usr/local/lib/workplace/memory.py"
install -m 644 "$here/guest/sshd_config" "$root/etc/ssh/sshd_config"
# Run the host tool on offline files. A chroot loses fakeroot's inode
# bookkeeping when groupadd replaces gshadow, leaking its mode to another file.
groupadd --prefix "$(realpath -e "$root")" --system workplace
[[ $(stat -c '%u:%g:%a' "$root/etc/gshadow") == 0:42:640 ]]
printf 'LABEL=P0WORK /work ext4 defaults,nosuid,nodev,prjquota 0 2\n' >"$root/etc/fstab"
# No generic public network defaults. These MACs are for the isolated diagnostic links.
for entry in 'access 52:54:00:50:00:01 10.0.2.15/24' 'services 52:54:00:50:00:02 10.77.0.2/30'; do
    read -r role mac address <<<"$entry"
    printf '[Match]\nMACAddress=%s\n[Network]\nAddress=%s\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n' "$mac" "$address" >"$root/etc/systemd/network/30-$role.network"
done
ln -s /usr/lib/systemd/system/systemd-networkd.service "$root/etc/systemd/system/multi-user.target.wants/systemd-networkd.service"
printf '[Unit]\nDescription=Workplace peer policy\nRequiresMountsFor=/work\nBefore=ssh.service\n[Service]\nRuntimeDirectory=workplace\nType=oneshot\nExecStart=/usr/local/lib/workplace/peer\nRemainAfterExit=yes\n' >"$root/etc/systemd/system/workplace-peer.service"
printf '[Service]\nExecStartPre=/usr/local/lib/workplace/accounts.py\n[Unit]\nRequiresMountsFor=/work\nRequires=workplace-peer.service\nAfter=workplace-peer.service systemd-logind.service\n' >"$root/etc/systemd/system/ssh.service.d/workplace.conf"
ln -sf /dev/null "$root/etc/systemd/system/sshd-keygen.service"
printf '[Slice]\nMemoryMax=6G\nCPUQuota=300%%\nTasksMax=4096\n' >"$root/etc/systemd/system/user-.slice.d/workplace.conf"
printf '[Unit]\nDescription=Restore active Worklanes\nConditionPathExists=/run/workplace/principals/%%u\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/worklane --restore\nExecStop=/usr/local/bin/worklane --suspend\nRemainAfterExit=yes\n' >"$root/etc/systemd/user/worklane.service"
ln -s ../worklane.service "$root/etc/systemd/user/default.target.wants/worklane.service"
printf '[Unit]\nDescription=Disposable memory observer\n[Service]\nType=notify\nExecStart=/usr/local/lib/workplace/memory.py\n' >"$root/etc/systemd/system/workplace-memory.service"
ln -s ../workplace-memory.service "$root/etc/systemd/system/multi-user.target.wants/workplace-memory.service"
cp "$root"/boot/vmlinuz-* "$work/live/vmlinuz"
cp "$root"/boot/initrd.img-* "$work/live/initrd.img"
rm -f "$root"/boot/{vmlinuz,initrd.img}-*
mksquashfs "$root" "$work/live/filesystem.squashfs" -noappend -no-progress -comp zstd -processors 4 -all-time "$3" -mkfs-time "$3"
bash "$repo/image/make-uefi-qcow2.sh" "$work/live" "$3" "$4"

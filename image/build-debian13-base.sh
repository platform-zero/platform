#!/usr/bin/env bash
# Produce a reviewed base input; pin its exact bytes before assembling an appliance.
set -euo pipefail
[[ $# == 3 ]] || { echo 'usage: build-debian13-base.sh DEBIAN_SNAPSHOT SECURITY_SNAPSHOT OUTPUT_TAR' >&2; exit 2; }
[[ $EUID == 0 && $(uname -m) == x86_64 ]] || { echo 'requires an amd64 Debian build host as root' >&2; exit 2; }
[[ $1 =~ ^[0-9]{8}T[0-9]{6}Z$ && $2 =~ ^[0-9]{8}T[0-9]{6}Z$ && ! -e $3 && ! -L $3 ]]
export LC_ALL=C TZ=UTC
umask 022
# Debian may mount /tmp as a small tmpfs; initramfs generation needs disk-backed scratch.
# Keep the work tree next to the output so both use the caller's chosen build volume.
work=$(mktemp -d --tmpdir="$(dirname -- "$3")" .p0-base.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mmdebstrap --mode=root --architectures=amd64 --variant=minbase \
    --aptopt='APT::Install-Recommends "false"' \
    --include=systemd-sysv,dbus,linux-image-amd64,live-boot,live-boot-initramfs-tools,initramfs-tools,isolinux,syslinux-common,podman,crun,netavark,aardvark-dns,nftables,openjdk-21-jre-headless \
    trixie "$root" \
    "deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/$1/ trixie main" \
    "deb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/$2/ trixie-security main"
# mmdebstrap tears down its own mounts. Keep the built kernel/initrd; no host identity enters the image.
rm -f "$root/var/lib/dbus/machine-id" "$root/etc/machine-id" "$root/var/lib/systemd/random-seed"
: > "$root/etc/machine-id"
# Bootstrap resolution is only for package acquisition; never ship the builder's resolver or hostname.
rm -f "$root/etc/resolv.conf" "$root/etc/hosts" "$root/etc/hostname"
: > "$root/etc/resolv.conf"
printf '127.0.0.1 localhost\n::1 localhost\n' > "$root/etc/hosts"
printf 'p0-appliance\n' > "$root/etc/hostname"
rm -rf "$root/var/lib/apt/lists/"* "$root/var/cache/apt/archives/"* "$root/var/log/"*
# Inventory without executing Podman in a mountless chroot (it requires /proc even for --version).
[[ -x $root/usr/bin/podman && -x $root/usr/lib/systemd/system-generators/podman-system-generator ]]
dpkg-query --admindir="$root/var/lib/dpkg" -W
mmdebstrap --version
tar --numeric-owner --xattrs --acls --sort=name -C "$root" -cf "$work/base.tar" .
ln -T -- "$work/base.tar" "$3"
sha256sum -- "$3"

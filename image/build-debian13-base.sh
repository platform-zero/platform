#!/usr/bin/env bash
# Produce the Debian base tar used by the image assembler.
set -euo pipefail
extra=
if [[ $# == 4 && $4 == --ntfy-capable ]]; then extra=,python3; set -- "$1" "$2" "$3"; fi
[[ $# == 3 ]] || { echo 'usage: build-debian13-base.sh DEBIAN_SNAPSHOT SECURITY_SNAPSHOT OUTPUT_TAR [--ntfy-capable]' >&2; exit 2; }
[[ $1 =~ ^[0-9]{8}T[0-9]{6}Z$ && $2 =~ ^[0-9]{8}T[0-9]{6}Z$ && ! -e $3 && ! -L $3 ]] || {
    echo 'expected two YYYYMMDDThhmmssZ snapshot timestamps and a new output path' >&2; exit 2;
}
[[ $EUID == 0 && $(id -g) == 0 ]] || { echo 'mmdebstrap --mode=root requires UID and primary GID zero' >&2; exit 2; }
export LC_ALL=C TZ=UTC
umask 022
# Debian may mount /tmp as a small tmpfs; initramfs generation needs disk-backed scratch.
# Keep the work tree next to the output so both use the caller's chosen build volume.
work=$(mktemp -d --tmpdir="$(dirname -- "$3")" .p0-base.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
# A setgid scratch parent otherwise leaks its group into the first apt/dpkg
# files created by mmdebstrap, before the packages set their own metadata.
chown 0:0 -- "$work"
chmod g-s -- "$work"
[[ $(stat -c '%u:%g:%a' -- "$work") == 0:0:700 ]]
root=$work/root
mmdebstrap --mode=root --architectures=amd64 --variant=minbase \
    --aptopt='APT::Install-Recommends "false"' \
    --include=systemd-sysv,dbus,openssl,util-linux,linux-image-amd64,live-boot,live-boot-initramfs-tools,initramfs-tools,isolinux,syslinux-common,podman,crun,netavark,aardvark-dns,nftables$extra \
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
for path in etc/apt/preferences.d etc/apt/sources.list.d var/cache/apt var/lib/apt var/lib/dpkg/triggers; do
    [[ -d $root/$path && ! -L $root/$path && $(stat -c '%u:%g' -- "$root/$path") == 0:0 && ! -g $root/$path ]] || {
        echo "unexpected base package metadata: $path" >&2; exit 1;
    }
done
tar --numeric-owner --xattrs --acls --sort=name -C "$root" -cf "$work/base.tar" .
sync -- "$work/base.tar"
ln -T -- "$work/base.tar" "$3"
sync -- "$(dirname -- "$3")"
sha256sum -- "$3"

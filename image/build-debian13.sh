#!/usr/bin/env bash
# Assemble the Debian base and the canonical Quadlet bundle into a UEFI boot disk.
set -euo pipefail
[[ $# == 4 ]] || { echo 'usage: build-debian13.sh BASE_TAR BUNDLE_DIR EPOCH OUTPUT.qcow2' >&2; exit 2; }
base=$1 bundle=$2 epoch=$3 output=$4
[[ $output == *.qcow2 ]] || { echo 'output must end in .qcow2' >&2; exit 2; }

# Emulate ownership and device nodes while unpacking/repacking the pinned tar. No mounts or chroot.
if (( EUID != 0 )); then
    exec fakeroot -- "$0" "$@"
fi
export LC_ALL=C TZ=UTC
umask 022
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
mapfile -t services < "$bundle/services.list"
for service in "${services[@]}"; do
    [[ $service =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*\.service$ ]] || { echo 'invalid service name in bundle' >&2; exit 2; }
    test -f "$bundle/units/${service%.service}.container"
done
shopt -s nullglob
units=("$bundle"/units/*.container "$bundle"/units/*.network)
images=("$bundle"/images/*.oci)

work=$(mktemp -d --tmpdir="$(dirname -- "$output")" .p0-image.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
live=$work/live
mkdir -p -- "$root" "$live"
# Preserve owners, modes, device nodes and xattrs. POSIX ACLs are not part of the SquashFS root format.
tar --extract --file "$base" --numeric-owner --same-permissions --xattrs --xattrs-include='*' --directory "$root"
# Stock Debian may leave mode-000 password database backups.
rm -f -- "$root/etc/shadow-" "$root/etc/gshadow-"
install -d -m 0755 "$root/var/lib/p0" "$root/etc/containers/systemd" "$root/usr/share/p0/images"
if (( ${#units[@]} )); then install -m 0644 -- "${units[@]}" "$root/etc/containers/systemd/"; fi
if (( ${#images[@]} )); then install -m 0644 -- "${images[@]}" "$root/usr/share/p0/images/"; fi
install -m 0644 -- "$bundle"/{services.list,volumes.tsv} "$root/usr/share/p0/"
install -D -m 0755 "$here/guest/prepare-site.sh" "$root/usr/libexec/p0/prepare-site"
install -m 0644 "$here/guest/storage.conf" "$root/etc/containers/storage.conf"
install -m 0644 "$here/guest/fstab" "$root/etc/fstab"
system=$root/etc/systemd/system
ln -sfn /dev/null "$system/podman.socket"
install -m 0644 "$here/guest/"{p0-appliance,p0-site-prepare}.service "$system/"
install -d -m 0755 "$system/multi-user.target.wants" "$system/p0-appliance.service.d"
ln -s ../p0-appliance.service "$system/multi-user.target.wants/p0-appliance.service"
{
    printf '[Unit]\n'
    for service in "${services[@]}"; do
        printf 'Requires=%s\nAfter=%s\n' "$service" "$service"
    done
} > "$system/p0-appliance.service.d/10-bundle.conf"
for service in "${services[@]}"; do
    install -d -m 0755 "$system/$service.d"
    printf '[Unit]\nRequires=p0-site-prepare.service\nAfter=p0-site-prepare.service\n' > "$system/$service.d/10-site.conf"
done

kernels=("$root/boot/"vmlinuz-*)
kernel=${kernels[0]##*/vmlinuz-}
install -m 0644 "${kernels[0]}" "$live/vmlinuz"
install -m 0644 "$root/boot/initrd.img-$kernel" "$live/initrd.img"
# Kernel and initrd are on the boot media, not duplicated in the squashfs.
env -u SOURCE_DATE_EPOCH mksquashfs "$root" "$live/filesystem.squashfs" -noappend -comp gzip -processors 1 \
    -exit-on-error -mkfs-time "$epoch" -all-time "$epoch" -e boot
"$here/make-uefi-qcow2.sh" "$live" "$epoch" "$output"

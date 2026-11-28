#!/usr/bin/env bash
# Assemble the Debian base, guest runtime and compiled seed.
set -euo pipefail
[[ $# == 5 ]] || { echo 'usage: build-debian13.sh BASE_TAR RUNTIME_DIST SEED_DIR EPOCH OUTPUT.qcow2|OUTPUT.iso' >&2; exit 2; }
base=$1 runtime=$2 seed=$3 epoch=$4 output=$5
case $output in
    *.qcow2|*.iso) ;;
    *) echo 'output must end in .qcow2 or .iso' >&2; exit 2 ;;
esac

# Emulate ownership and device nodes while unpacking/repacking the pinned tar. No mounts or chroot.
if (( EUID != 0 )); then
    exec fakeroot -- "$0" "$@"
fi
export LC_ALL=C TZ=UTC
umask 022
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d --tmpdir="$(dirname -- "$output")" .p0-image.XXXXXXXX)
iso_temp=
trap 'rm -rf -- "$work"; [[ -z $iso_temp ]] || rm -f -- "$iso_temp"' EXIT
mkdir -p -- "$work/root" "$work/media/live"
root=$work/root
media=$work/media
# Preserve owners, modes, device nodes and xattrs. POSIX ACLs are not part of the SquashFS root format.
tar --extract --file "$base" --numeric-owner --same-permissions --xattrs --xattrs-include='*' --directory "$root"
install -D -m 0755 "$runtime/bin/p0-runtime" "$root/opt/p0/bin/p0-runtime"
install -d "$root/opt/p0/lib" "$root/usr/share/p0"
install -m 0644 "$runtime"/lib/*.jar "$root/opt/p0/lib/"
seed_info=$("$root/opt/p0/bin/p0-runtime" stage-seed "$seed" "$root/usr/share/p0/seed")
storage=storage-overlay.conf
if [[ ${seed_info##* } == runtimeAbi=1 ]]; then storage=storage.conf; fi
# Stock Debian may leave mode-000 password database backups. They are not appliance inputs.
rm -f -- "$root/etc/shadow-" "$root/etc/gshadow-"
install -d -m 0755 "$root/var/lib/p0" "$root/etc/containers" "$root/etc/systemd/system/multi-user.target.wants"
install -m 0644 "$here/guest/$storage" "$root/etc/containers/storage.conf"
ln -sfn /dev/null "$root/etc/systemd/system/podman.socket"
for name in p0-appliance.service p0-update.service; do
    install -m 0644 "$here/guest/$name" "$root/etc/systemd/system/$name"
    ln -s "../$name" "$root/etc/systemd/system/multi-user.target.wants/$name"
done
install -m 0644 "$here/guest/fstab" "$root/etc/fstab"
kernels=("$root/boot/"vmlinuz-*)
kernel=${kernels[0]##*/vmlinuz-}
install -m 0644 "${kernels[0]}" "$media/live/vmlinuz"
install -m 0644 "$root/boot/initrd.img-$kernel" "$media/live/initrd.img"
# Kernel and initrd are on the boot media, not duplicated in the squashfs.
env -u SOURCE_DATE_EPOCH mksquashfs "$root" "$media/live/filesystem.squashfs" -noappend -comp gzip -processors 1 \
    -exit-on-error -mkfs-time "$epoch" -all-time "$epoch" -e boot

if [[ $output == *.qcow2 ]]; then
    "$here/make-uefi-qcow2.sh" "$media/live" "$epoch" "$output"
    exit
fi

iso_temp=$(mktemp --tmpdir="$(dirname -- "$output")" .p0-iso.XXXXXXXX)
install -d -m 0755 "$media/isolinux"
install -m 0644 "$root/usr/lib/ISOLINUX/isolinux.bin" "$media/isolinux/isolinux.bin"
install -m 0644 "$root/usr/lib/syslinux/modules/bios/ldlinux.c32" "$media/isolinux/ldlinux.c32"
install -m 0644 "$here/guest/isolinux.cfg" "$media/isolinux/isolinux.cfg"
stamp=$(date -u -d "@$epoch" +%Y%m%d%H%M%S00)
SOURCE_DATE_EPOCH=$epoch xorriso -as mkisofs -R -V P0DEBIAN13 \
    --modification-date="$stamp" --set_all_file_dates "$stamp" \
    -b isolinux/isolinux.bin -c isolinux/boot.cat -no-emul-boot -boot-load-size 4 -boot-info-table \
    -o "$iso_temp" "$media"
chmod 0644 "$iso_temp"
ln -T -- "$iso_temp" "$output" # publish atomically, never clobber an existing output
sha256sum -- "$output"

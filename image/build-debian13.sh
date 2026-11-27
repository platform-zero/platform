#!/usr/bin/env bash
# Assemble only the Debian base, guest runtime, public trust key and admitted seed.
set -euo pipefail
[[ $# == 7 ]] || { echo 'usage: build-debian13.sh BASE_TAR BASE_SHA256 RUNTIME_DIST SEED_DIR PUBLIC_KEY_DER EPOCH OUTPUT_ISO' >&2; exit 2; }
base=$1 expected=$2 runtime=$3 seed=$4 key=$5 epoch=$6 output=$7
[[ $EUID == 0 && $expected =~ ^[a-f0-9]{64}$ && $epoch =~ ^[1-9][0-9]{8,9}$ && ! -e $output && ! -L $output ]]
export LC_ALL=C TZ=UTC
umask 022
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
iso_temp=
trap 'rm -rf -- "$work"; [[ -z $iso_temp ]] || rm -f -- "$iso_temp"' EXIT
iso_temp=$(mktemp --tmpdir="$(dirname -- "$output")" .p0-iso.XXXXXXXX)
cp --reflink=auto -- "$base" "$work/base.tar"
[[ $(sha256sum < "$work/base.tar") == "$expected  -" ]] || { echo 'Debian base checksum mismatch' >&2; exit 1; }
mkdir -- "$work/root" "$work/iso"
root=$work/root
iso=$work/iso
stage=$work/payload
# Verify the staged inputs, then copy those exact bytes without importing OCI on the host.
install -D -m 0755 "$runtime/bin/p0-runtime" "$stage/opt/p0/bin/p0-runtime"
for pattern in runtime.jar contracts.jar 'annotations-*.jar' 'kotlin-stdlib-*.jar' \
    'kotlinx-serialization-core-jvm-*.jar' 'kotlinx-serialization-json-jvm-*.jar'; do
    # Intentional glob within a quoted parent; exactly one jar per allowlisted dependency.
    # shellcheck disable=SC2206
    jars=("$runtime/lib/"$pattern)
    [[ ${#jars[@]} == 1 && -f ${jars[0]} ]]
    install -D -m 0644 "${jars[0]}" "$stage/opt/p0/lib/$(basename -- "${jars[0]}")"
done
install -D -m 0644 "$key" "$stage/etc/p0/trust.der"
for name in bundle.json bundle.sig caddy.oci valkey.oci; do
    [[ -f $seed/$name && ! -L $seed/$name ]]
    install -D -m 0644 "$seed/$name" "$stage/usr/share/p0/seed/$name"
done
"$stage/opt/p0/bin/p0-runtime" verify "$stage/usr/share/p0/seed" "$stage/etc/p0/trust.der"
tar --extract --file "$work/base.tar" --numeric-owner --same-permissions --xattrs --xattrs-include='*' --acls --directory "$root"
# shellcheck disable=SC1091
( source "$root/etc/os-release"; [[ $ID == debian && $VERSION_ID == 13 ]] )
[[ -x $root/usr/bin/podman && -x $root/usr/lib/systemd/system-generators/podman-system-generator ]]
[[ ! -e $root/opt/p0 && ! -e $root/etc/p0 && ! -e $root/usr/share/p0 ]]
cp -a -- "$stage/." "$root/"
install -d -m 0755 "$root/var/lib/p0" "$root/etc/containers" "$root/etc/systemd/system/multi-user.target.wants"
install -m 0644 "$here/guest/storage.conf" "$root/etc/containers/storage.conf"
ln -sfn /dev/null "$root/etc/systemd/system/podman.socket"
for name in p0-appliance.service p0-update.service; do
    install -m 0644 "$here/guest/$name" "$root/etc/systemd/system/$name"
    ln -s "../$name" "$root/etc/systemd/system/multi-user.target.wants/$name"
done
install -m 0644 "$here/guest/fstab" "$root/etc/fstab"
install -d -m 0755 "$iso/live" "$iso/isolinux"
kernels=("$root/boot/"vmlinuz-*)
[[ ${#kernels[@]} == 1 && -f ${kernels[0]} ]]
kernel=${kernels[0]##*/vmlinuz-}
install -m 0644 "${kernels[0]}" "$iso/live/vmlinuz"
install -m 0644 "$root/boot/initrd.img-$kernel" "$iso/live/initrd.img"
install -m 0644 "$root/usr/lib/ISOLINUX/isolinux.bin" "$iso/isolinux/isolinux.bin"
install -m 0644 "$root/usr/lib/syslinux/modules/bios/ldlinux.c32" "$iso/isolinux/ldlinux.c32"
install -m 0644 "$here/guest/isolinux.cfg" "$iso/isolinux/isolinux.cfg"
# Kernel and initrd are on the boot media, not duplicated in the squashfs.
env -u SOURCE_DATE_EPOCH mksquashfs "$root" "$iso/live/filesystem.squashfs" -noappend -comp gzip -processors 1 \
    -mkfs-time "$epoch" -all-time "$epoch" -e boot
stamp=$(date -u -d "@$epoch" +%Y%m%d%H%M%S00)
SOURCE_DATE_EPOCH=$epoch xorriso -as mkisofs -R -V P0DEBIAN13 \
    --modification-date="$stamp" --set_all_file_dates "$stamp" \
    -b isolinux/isolinux.bin -c isolinux/boot.cat -no-emul-boot -boot-load-size 4 -boot-info-table \
    -o "$iso_temp" "$iso"
chmod 0644 "$iso_temp"
ln -T -- "$iso_temp" "$output" # publish atomically, never clobber an existing output
sha256sum -- "$output"

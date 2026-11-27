#!/usr/bin/env bash
# Package a prepared live payload as a native BIOS hard disk, using only regular files.
set -euo pipefail
[[ $# == 4 ]] || { echo 'usage: make-bios-qcow2.sh LIVE_DIR SYSLINUX_MBR_BIN EPOCH OUTPUT_QCOW2' >&2; exit 2; }
live=$1 mbr=$2 epoch=$3 output=$4
[[ $epoch =~ ^[1-9][0-9]{8,9}$ && $epoch -ge 315532800 && $epoch -le 4294967295 ]]
[[ -f $mbr && $(stat -c %s -- "$mbr") == 440 && ! -e $output && ! -L $output ]]
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$epoch
umask 022
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
qcow2_temp=
trap 'rm -rf -- "$work"; [[ -z $qcow2_temp ]] || rm -f -- "$qcow2_temp"' EXIT
qcow2_temp=$(mktemp --tmpdir="$(dirname -- "$output")" .p0-qcow2.XXXXXXXX)
install -d "$work/live"
bytes=0
for name in vmlinuz initrd.img filesystem.squashfs; do
    install -m 0644 -- "$live/$name" "$work/live/$name"
    size=$(stat -c %s -- "$work/live/$name")
    (( size > 0 && size <= 4294967295 )) || { echo "invalid FAT32 payload size: $name" >&2; exit 1; }
    bytes=$((bytes + size))
done
install -m 0644 "$here/guest/syslinux.cfg" "$work/syslinux.cfg"
touch -d "@$epoch" -- "$work/syslinux.cfg" "$work/live" "$work/live/"*

# 1 MiB alignment, one active FAT32/LBA partition, and room for FAT metadata and bootloader files.
sector=512 start=2048 backup=6
mib=$((1024 * 1024))
offset=$((sector * start))
raw=$work/root.raw
truncate -s "$((offset + ((bytes + mib - 1) / mib + 64) * mib))" "$raw"
printf 'label: dos\nlabel-id: 0x50305254\nunit: sectors\n\nstart=%s, type=c, bootable\n' "$start" |
    sfdisk --no-reread --no-tell-kernel "$raw"
# Install only the MBR bootstrap, preserving the partition table and signature written by sfdisk.
dd if="$mbr" of="$raw" bs=440 count=1 conv=notrunc status=none
mkfs.fat --invariant --mbr=n -F 32 -S "$sector" -b "$backup" -h "$start" -n P0ROOT --offset "$start" "$raw"
syslinux --install --offset "$offset" "$raw"
# Syslinux installs the partition boot code into the primary VBR only. Mirror it to FAT32's backup.
dd if="$raw" of="$raw" bs="$sector" skip="$start" seek="$((start + backup))" count=1 conv=notrunc status=none
mcopy -i "$raw@@$offset" -m "$work/syslinux.cfg" ::/
mcopy -i "$raw@@$offset" -sm "$work/live" ::/

qemu-img convert -m 1 -f raw -O qcow2 -o compat=1.1,cluster_size=65536,lazy_refcounts=off "$raw" "$qcow2_temp"
qemu-img check -f qcow2 "$qcow2_temp"
chmod 0644 "$qcow2_temp"
ln -T -- "$qcow2_temp" "$output"
sha256sum -- "$output"

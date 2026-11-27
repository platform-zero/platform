#!/usr/bin/env bash
# Assemble a standalone x86-64 UEFI disk using regular files, without touching host EFI variables.
set -euo pipefail
[[ $# == 3 ]] || { echo 'usage: make-uefi-qcow2.sh LIVE_DIR EPOCH OUTPUT_QCOW2' >&2; exit 2; }
live=$1 epoch=$2 output=$3
[[ $epoch =~ ^[1-9][0-9]{8,9}$ && $epoch -ge 315532800 && $epoch -le 4294967295 && ! -e $output && ! -L $output ]]
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=$epoch
umask 022
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d --tmpdir="$(dirname -- "$output")" .p0-disk.XXXXXXXX)
qcow2_temp=
trap 'rm -rf -- "$work"; [[ -z $qcow2_temp ]] || rm -f -- "$qcow2_temp"' EXIT
qcow2_temp=$(mktemp --tmpdir="$(dirname -- "$output")" .p0-qcow2.XXXXXXXX)
install -d "$work/live" "$work/EFI/BOOT"
bytes=0
for name in vmlinuz initrd.img filesystem.squashfs; do
    install -m 0644 -- "$live/$name" "$work/live/$name"
    size=$(stat -c %s -- "$work/live/$name")
    (( size > 0 && size <= 4294967295 )) || { echo "invalid FAT32 payload size: $name" >&2; exit 1; }
    bytes=$((bytes + size))
done
# GRUB, not the build shell, expands $root.
# shellcheck disable=SC2016
printf '%s\n' 'search --no-floppy --label P0ROOT --set=root' 'set prefix=($root)/EFI/BOOT' > "$work/early.cfg"
grub-mkimage -O x86_64-efi -p /EFI/BOOT -c "$work/early.cfg" -o "$work/EFI/BOOT/BOOTX64.EFI" \
    part_gpt fat normal search search_label linux boot
install -m 0644 "$here/guest/grub.cfg" "$work/EFI/BOOT/grub.cfg"
touch -d "@$epoch" "$work/EFI" "$work/EFI/BOOT" "$work/EFI/BOOT/"* "$work/live" "$work/live/"*
mib=$((1024 * 1024)); esp_mib=$(((bytes + mib - 1) / mib + 128)); start=2048
raw=$work/root.raw; esp=$work/esp.fat
truncate -s "$((esp_mib * mib))" "$esp"
mkfs.fat --invariant -F 32 -h "$start" -n P0ROOT "$esp"
mcopy -i "$esp" -sm "$work/EFI" "$work/live" ::/
# Leave one MiB at each end for GPT. Fix both GUIDs for reproducible image bytes.
truncate -s "$(((esp_mib + 2) * mib))" "$raw"
printf 'label: gpt\nlabel-id: 817e8e19-a141-4dbf-b346-c22e997e1171\n\nstart=%s,size=%s,type=U,uuid=8ae96d43-ce70-4f89-90b2-d1de82464653,name="P0ROOT"\n' "$start" "$((esp_mib * 2048))" | sfdisk --no-reread --no-tell-kernel "$raw"
dd if="$esp" of="$raw" bs=1M seek=1 conv=notrunc,sparse status=none
qemu-img convert -m 1 -f raw -O qcow2 -o compat=1.1,cluster_size=65536,lazy_refcounts=off "$raw" "$qcow2_temp"
qemu-img check -f qcow2 "$qcow2_temp"
chmod 0644 "$qcow2_temp"
ln -T -- "$qcow2_temp" "$output"
sha256sum -- "$output"

#!/usr/bin/env bash
# Package one trusted, freshly staged Debian tree. The published template is
# never booted in place: provision a separate writable disk per installation.
set -euo pipefail
[[ $# == 3 && -d $1 && $2 =~ ^[1-9][0-9]{8,9}$ && ! -e $3 && ! -L $3 ]] || {
    echo 'usage: make-uefi-qcow2.sh STAGED_ROOT EPOCH NEW.qcow2' >&2; exit 2;
}
export LC_ALL=C TZ=UTC PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022
here=$(cd -- "$(dirname -- "$0")" && pwd)
root=$1 epoch=$2 output=$3
work=$(mktemp -d --tmpdir="$(dirname -- "$output")" .p0-uefi.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
# Debian's kernel hooks update /vmlinuz and /initrd.img together on upgrade.
# Validate the initial pair without following absolute guest symlinks on the host.
kernels=("$root"/boot/vmlinuz-*)
[[ ${#kernels[@]} == 1 && -s ${kernels[0]} && ! -L ${kernels[0]} ]]
version=${kernels[0]##*/vmlinuz-}
[[ -s $root/boot/initrd.img-$version && ! -L $root/boot/initrd.img-$version ]]
ln -sfnT "boot/vmlinuz-$version" "$root/vmlinuz"
ln -sfnT "boot/initrd.img-$version" "$root/initrd.img"
install -D -m 0644 "$here/guest/grub.cfg" "$root/boot/grub/grub.cfg"
# Avoid persisting diagnostic logs, core dumps or per-site journals on the OS disk.
install -d "$root/etc/systemd/journald.conf.d" "$root/etc/systemd/coredump.conf.d"
printf '[Journal]\nStorage=volatile\n' > "$root/etc/systemd/journald.conf.d/90-p0.conf"
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' > "$root/etc/systemd/coredump.conf.d/90-p0.conf"
mkdir -p "$work/esp/EFI/BOOT"
# shellcheck disable=SC2016
printf '%s\n' 'search --no-floppy --label P0ROOT --set=root' 'set prefix=($root)/boot/grub' > "$work/early.cfg"
SOURCE_DATE_EPOCH=$epoch grub-mkimage -O x86_64-efi -p /boot/grub -c "$work/early.cfg" -o "$work/esp/EFI/BOOT/BOOTX64.EFI" \
    part_gpt fat ext2 normal search search_label linux boot
find "$work/esp" -exec touch -h -d "@$epoch" {} +
mib=$((1024 * 1024))
esp_mib=64
# Leave at least four GiB of update room on small installations, plus room
# proportional to the installed payload on larger graphs. Unused space is sparse.
bytes=$(du -sb -- "$root" | cut -f1)
media_mib=$(((bytes * 125 / 100 + mib - 1) / mib + 4608))
truncate -s "$((esp_mib * mib))" "$work/esp.fat"
mkfs.fat --invariant -F 32 -h 2048 -n P0ESP "$work/esp.fat"
SOURCE_DATE_EPOCH=$epoch mcopy -i "$work/esp.fat" -sm "$work/esp/EFI" ::/
# shellcheck source=image/boot-media.sh
source "$here/boot-media.sh"
make_boot_ext4 "$root" "$epoch" "$((media_mib * mib))" "$work/media.ext4"
media_start=$((esp_mib + 1))
truncate -s "$(((media_start + media_mib + 1) * mib))" "$work/root.raw"
printf 'label: gpt\nlabel-id: 817e8e19-a141-4dbf-b346-c22e997e1171\n\nstart=2048,size=%s,type=U,uuid=8ae96d43-ce70-4f89-90b2-d1de82464653,name="P0ESP"\nstart=%s,size=%s,type=L,uuid=b04321fd-6cc4-4f8b-b500-31bb8e2f36c9,name="P0ROOT"\n' \
    "$((esp_mib * 2048))" "$((media_start * 2048))" "$((media_mib * 2048))" |
    sfdisk --quiet --no-reread --no-tell-kernel "$work/root.raw"
dd if="$work/esp.fat" of="$work/root.raw" bs=1M seek=1 conv=notrunc,sparse status=none
dd if="$work/media.ext4" of="$work/root.raw" bs=1M seek="$media_start" conv=notrunc,sparse status=none
qemu-img convert -m 1 -f raw -O qcow2 -o compat=1.1,cluster_size=65536,lazy_refcounts=off "$work/root.raw" "$work/result.qcow2"
chmod 0644 "$work/result.qcow2"
sync -- "$work/result.qcow2"
ln -T -- "$work/result.qcow2" "$output"
sync -- "$(dirname -- "$output")"
sha256sum -- "$output"

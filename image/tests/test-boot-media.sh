#!/bin/bash
# Test the large-image ext4 path without needing a multi-GiB fake payload.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C TZ=UTC
if (( EUID != 0 )); then exec fakeroot -- bash "$0"; fi
umask 077
# shellcheck source=image/boot-media.sh
source "$(dirname "$0")/../boot-media.sh"
w=$(mktemp -d); trap 'rm -rf -- "$w"' EXIT
epoch=1780000000
build() {
    local root=$w/$1 file
    mkdir -p "$root/boot/grub"
    for file in boot/grub/grub.cfg vmlinuz initrd.img; do
        printf '%s\n' "$file" > "$root/$file"
    done
    ln -s vmlinuz "$root/link"
    ln "$root/initrd.img" "$root/hard link"
    make_boot_ext4 "$root" "$epoch" 32M "$w/$1.raw"
}
build a
sleep 2
build b
cmp "$w/a.raw" "$w/b.raw"
echo 'PASS: large-image boot filesystem is identical across distinct source inode times.'

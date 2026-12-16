# shellcheck shell=bash
# Sourced by build-debian13.sh. Only newly created immutable boot media;
# never normalize timestamps on site or workplace state.
make_boot_ext4() (
    set -euo pipefail
    local tree=$1 stamp=$2 bytes=$3 media=$4 path field wanted
    local paths=(/EFI /EFI/BOOT /EFI/BOOT/grub.cfg /live /live/vmlinuz /live/initrd.img /live/filesystem.squashfs)
    [[ $stamp =~ ^[1-9][0-9]{8,9}$ && ! -e $media && ! -L $media ]] || exit 2
    for path in "${paths[@]}"; do [[ -e $tree$path && ! -L $tree$path ]] || exit 2; done
    [[ $(find "$tree" -mindepth 1 -printf . | wc -c) == "${#paths[@]}" ]] || exit 2
    ( set -C; : > "$media" ) || exit 2
    truncate -s "$bytes" "$media"
    export E2FSPROGS_FAKE_TIME=$stamp
    mke2fs -q -F -t ext4 -m 0 -L P0ROOT \
        -U b04321fd-6cc4-4f8b-b500-31bb8e2f36c8 \
        -E lazy_itable_init=0,lazy_journal_init=0,hash_seed=b04321fd-6cc4-4f8b-b500-31bb8e2f36c8 \
        -O ^has_journal,^metadata_csum_seed,^orphan_file -d "$tree" "$media"
    # mke2fs -d imports ctime even after touch; enumerating a directory can
    # also change atime. debugfs can exit zero on error, so verify each inode.
    for path in "${paths[@]}"; do
        for field in ctime atime mtime; do
            printf 'set_inode_field %s %s @%s\n' "$path" "$field" "$stamp"
        done
    done | debugfs -w -f - "$media" >/dev/null
    printf -v wanted '0x%08x:00000000' "$stamp"
    for path in "${paths[@]}"; do
        [[ $(debugfs -R "stat $path" "$media" 2>/dev/null | grep -Ec "^[[:space:]]*[acm]time: $wanted ") == 3 ]] || exit 1
    done
    e2fsck -fn "$media" >/dev/null
)

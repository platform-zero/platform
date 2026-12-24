# shellcheck shell=bash
# Populate only a new OS template. Never run on an installed root or site.
make_boot_ext4() (
    set -euo pipefail
    local tree=$1 stamp=$2 bytes=$3 media=$4 used errors
    [[ $stamp =~ ^[1-9][0-9]{8,9}$ && ! -e $media && ! -L $media ]] || exit 2
    [[ -d $tree/boot && -s $tree/vmlinuz && -s $tree/initrd.img && -s $tree/boot/grub/grub.cfg ]] || exit 2
    ( set -C; : > "$media" ) || exit 2
    truncate -s "$bytes" "$media"
    export E2FSPROGS_FAKE_TIME=$stamp
    # Keep the journal: this is the running root, not a read-only transport.
    # Debian mke2fs -d honors fakeroot ownership, device numbers and xattrs.
    mke2fs -q -F -t ext4 -m 1 -L P0ROOT \
        -U b04321fd-6cc4-4f8b-b500-31bb8e2f36c8 \
        -E lazy_itable_init=0,lazy_journal_init=0,hash_seed=b04321fd-6cc4-4f8b-b500-31bb8e2f36c8 \
        -O has_journal,^metadata_csum_seed,^orphan_file -d "$tree" "$media"
    # mke2fs imports source ctime and access times. Address inodes, not
    # potentially untrusted file names. Fresh -d allocations start at 12.
    used=$(dumpe2fs -h "$media" | awk '/^Inode count:/{n=$3} /^Free inodes:/{print n-$3}')
    [[ $used =~ ^[0-9]+$ && $used -gt 11 ]]
    errors=$(mktemp)
    trap 'rm -f -- "$errors"' EXIT
    awk -v end="$used" -v epoch="$stamp" 'BEGIN {
        for (i=12; i<=end; ++i) for(j=1;j<=3;j++)
            printf "set_inode_field <%d> %stime @%s\n", i, substr("acm",j,1), epoch
    }' | debugfs -w -f - "$media" >/dev/null 2>"$errors"
    # debugfs can return zero after an error.
    if grep -v '^debugfs [0-9]' "$errors" >&2; then exit 1; fi
    e2fsck -fn "$media" >/dev/null
)

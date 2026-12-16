#!/bin/bash
# Same-host portability diagnostic: expose only the supplied directory under
# /mnt/stack/moved. The host OS, tools and /dev/kvm are still prerequisites.
set -euo pipefail
umask 077
mapping=(--map-current-user --keep-caps)
if [[ ${1-} == --assemble ]]; then
    # fakeroot still needs the base archive's UIDs/GIDs to be representable.
    # These are subordinate IDs in a disposable user namespace, not host root.
    mapping=(--map-auto --map-root-user)
    shift
fi
[[ $# -ge 2 && $EUID != 0 ]] || exit 2
src=$(realpath -e -- "$1"); shift
[[ $src == /mnt/stack/*/* && -d $src && $(stat -c '%u:%a' "$src") == "$EUID:700" ]]
[[ $(findmnt -no SOURCE,FSTYPE -T "$src") =~ ^/dev/sdb1[[:space:]]+ext4$ ]]
cd /
# shellcheck disable=SC2016 # $HOME, $1 and $@ belong to the inner shell.
exec env -i PATH=/usr/local/bin:/usr/sbin:/usr/bin:/bin LANG=C.UTF-8 HOME=/home/destination \
  unshare "${mapping[@]}" --mount --propagation private --net --pid --fork --mount-proc \
  bash -euc '
    umask 077
    for d in /tmp /home /run /var/tmp; do mount -i -t tmpfs -o mode=700 tmpfs "$d"; done
    mkdir -m 700 /tmp/input "$HOME"
    mount -i --bind "$1" /tmp/input
    shift
    mount -i -t tmpfs -o mode=700 tmpfs /mnt
    mkdir -p /mnt/stack/moved
    mount -i --bind /tmp/input /mnt/stack/moved
    umount -i /tmp/input
    cd /mnt/stack/moved
    ip link set lo up
    exec setpriv --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all "$@"
  ' destination "$src" "$@"

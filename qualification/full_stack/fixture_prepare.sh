#!/bin/bash
# Injected only into p0-site-prepare on a fresh disposable site. Mounts stay
# in this process's private mount namespace; never stage templates on P0SITE.
set -euo pipefail
umask 077
root=/usr/share/p0
source=/dev/disk/by-id/virtio-p0-qualification
cmp -s "$root/site-policy.list" <(printf 'operator-only-sso-v1\n')
mountpoint -q /var/lib/p0
prior=$(find /var/lib/p0 -mindepth 1 -maxdepth 1 ! -name lost+found -print -quit)
[[ -z $prior ]]
IFS= read -r header < "$CREDENTIALS_DIRECTORY/p0-commission-v1"
[[ $header == P0-COMMISSION-FULLSSO13 ]]
for ((i=0; i<100; i++)); do
    [[ ! -b $source ]] || break
    sleep .1
done
[[ -b $source && $(blockdev --getro "$source") == 1 && $(blockdev --getsize64 "$source") -le 33554432 ]]
work=/run/p0-qualification
[[ -d $work && ! -L $work && ! -e $work/templates ]]
# Hash the private copy, not a second read of the host device.
head -c 33554433 "$source" > "$work/data.tar"
sha256sum < "$work/data.tar" | cut -d' ' -f1 | cmp -s - "$root/qualification.sha256"
mkdir "$work/templates"
tar -xf "$work/data.tar" -C "$work/templates"
rm "$work/data.tar"
for path in "$work/templates"/site-*templates "$work/templates/site-policy.list"; do
    target=$root/${path##*/}
    [[ ! -L $target && ( -d $target || $target == "$root/site-policy.list" ) ]]
    mount -o bind,ro,nosuid,nodev,noexec "$path" "$target"
done
grep -Fxq full-stack-sso-roster "$root/site-policy.list"
exec /usr/libexec/p0/prepare-site

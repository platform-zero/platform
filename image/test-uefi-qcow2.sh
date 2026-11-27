#!/usr/bin/env bash
# Offline structure and reproducibility check only. The payload is deliberately not bootable Linux.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: test-uefi-qcow2.sh RUNTIME_DIST' >&2; exit 2; }
runtime=$1
export LC_ALL=C TZ=UTC
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
root=$work/base
seed=$work/seed
install -d "$root/etc" "$root/boot" "$root/dev" "$seed"
printf 'ID=debian\nVERSION_ID=13\n' > "$root/etc/os-release"
printf 'synthetic kernel\n' > "$root/boot/vmlinuz-fixture"
printf 'synthetic initrd\n' > "$root/boot/initrd.img-fixture"
install -D -m 0755 /dev/null "$root/usr/bin/podman"
install -D -m 0755 /dev/null "$root/usr/lib/systemd/system-generators/podman-system-generator"
# The inner shell expands its own positional parameters.
# shellcheck disable=SC2016
fakeroot -- bash -eu -c '
    mknod "$1/dev/null" c 1 3
    chown -R 0:0 "$1"
    chown 123:456 "$1/usr/bin/podman"
    setcap cap_net_bind_service=ep "$1/usr/bin/podman"
    tar --numeric-owner --xattrs --xattrs-include="*" -C "$1" -cf "$2" .
' bash "$root" "$work/base.tar"
# Model the mode-000 account database backups that a real Debian bootstrap can leave.
python3 - "$work/base.tar" <<'PY'
import io
import sys
import tarfile

with tarfile.open(sys.argv[1], 'a') as archive:
    for name in ('./etc/shadow-', './etc/gshadow-'):
        entry = tarfile.TarInfo(name)
        data = b'fixture database backup\n'
        entry.mode, entry.size = 0, len(data)
        archive.addfile(entry, io.BytesIO(data))
PY
base_sha=$(sha256sum "$work/base.tar" | cut -d' ' -f1)
python3 - "$seed" <<'PY'
import hashlib
import json
import pathlib
import sys

seed = pathlib.Path(sys.argv[1])
images = {}
for name in ('caddy', 'valkey'):
    payload = f'synthetic {name} archive'.encode()
    (seed / f'{name}.oci').write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    images[name] = dict(id=digest, manifest=f'sha256:{digest}', archiveSha256=digest)
files = dict.fromkeys(('Caddyfile', 'valkey.conf', 'p0-slice-caddy.container', 'p0-slice-valkey.container'), 'fixture')
(seed / 'bundle.json').write_text(json.dumps(dict(profile='p0-debian13-amd64', runtimeAbi=1, stateAbi=1,
                                                  sequence=1, images=images, files=files)))
PY
(umask 077; openssl genpkey -algorithm ED25519 -outform DER -out "$work/private.der")
openssl pkey -inform DER -in "$work/private.der" -pubout -outform DER -out "$work/public.der"
openssl pkeyutl -sign -keyform DER -inkey "$work/private.der" -rawin -in "$seed/bundle.json" -out "$seed/bundle.sig"
assemble() {
    "$here/build-debian13.sh" "$work/base.tar" "$base_sha" "$runtime" "$seed" "$work/public.der" 1767225600 "$1"
}
# The rootless assembler still rejects the wrong base checksum before publishing a disk.
if "$here/build-debian13.sh" "$work/base.tar" "$(printf '%064d' 0)" "$runtime" "$seed" \
    "$work/public.der" 1767225600 "$work/bad.qcow2" 2> "$work/bad.log"; then
    echo 'wrong base checksum unexpectedly accepted' >&2
    exit 1
fi
[[ ! -e $work/bad.qcow2 ]]
grep -F 'Debian base checksum mismatch' "$work/bad.log"
assemble "$work/first.qcow2"
sleep 2 # FAT timestamps have two-second resolution; don't hide accidental wall-clock timestamps.
assemble "$work/second.qcow2"
cmp "$work/first.qcow2" "$work/second.qcow2"
qemu-img info --output=json -f qcow2 "$work/first.qcow2" > "$work/info.json"
qemu-img convert -f qcow2 -O raw "$work/first.qcow2" "$work/root.raw"
jq -e '.format == "qcow2" and (has("backing-filename") | not)' "$work/info.json"
sfdisk --verify "$work/root.raw"
sectors=$(sfdisk --json "$work/root.raw" | jq -er '.partitiontable | select(.label == "gpt" and .sectorsize == 512 and (.partitions|length) == 1) | .partitions[0] | select(.start == 2048 and (.type|ascii_upcase) == "C12A7328-F81F-11D2-BA4B-00A0C93EC93B") | .size')
dd if="$work/root.raw" of="$work/fat.img" bs=512 skip=2048 count="$sectors" status=none
fsck.fat -n "$work/fat.img"
fat=$work/fat.img
mkdir "$work/extracted"
for name in EFI/BOOT/BOOTX64.EFI EFI/BOOT/grub.cfg live/vmlinuz live/initrd.img live/filesystem.squashfs; do
    mcopy -i "$fat" "::/$name" "$work/extracted/"
done
grub-file --is-x86_64-efi "$work/extracted/BOOTX64.EFI"
cmp "$here/guest/grub.cfg" "$work/extracted/grub.cfg"
cmp "$root/boot/vmlinuz-fixture" "$work/extracted/vmlinuz"
cmp "$root/boot/initrd.img-fixture" "$work/extracted/initrd.img"
squash=$work/extracted/filesystem.squashfs
unsquashfs -cat "$squash" etc/fstab > "$work/fstab"
cmp "$here/guest/fstab" "$work/fstab"
unsquashfs -ll "$squash" etc > "$work/etc-listing"
if grep -Eq '/(shadow|gshadow)-$' "$work/etc-listing"; then
    echo 'stock account database backup unexpectedly shipped' >&2
    exit 1
fi
unsquashfs -cat "$squash" usr/share/p0/seed/bundle.json > "$work/bundle.json"
cmp "$seed/bundle.json" "$work/bundle.json"
unsquashfs -cat "$squash" etc/p0/trust.der > "$work/installed-trust.der"
cmp "$work/public.der" "$work/installed-trust.der"
unsquashfs -ll "$squash" dev/null > "$work/listing"
grep -E '^crw.*root/root.*1, *3.*squashfs-root/dev/null$' "$work/listing"
# Check that the rootless tar-to-squashfs pipeline preserved owner IDs and Linux capabilities.
# shellcheck disable=SC2016
fakeroot -- bash -euo pipefail -c '
    unsquashfs -processors 1 -d "$2" "$1" usr/bin/podman
    test "$(stat -c %u:%g "$2/usr/bin/podman")" = 123:456
    getcap "$2/usr/bin/podman" | grep "cap_net_bind_service=ep$"
' bash "$squash" "$work/squash-extracted"
echo 'QCOW2 offline structure, payload and byte reproducibility checks passed (no firmware execution).'

#!/usr/bin/env bash
# Offline structure and reproducibility check only. The payload is deliberately not bootable Linux.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: test-uefi-qcow2.sh CANONICAL_BUNDLE_DIR' >&2; exit 2; }
bundle=$(realpath -- "$1")
export LC_ALL=C TZ=UTC
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
root=$work/base
install -d "$root/etc/containers" "$root/etc/systemd/system" "$root/boot" "$root/dev"
printf 'ID=debian\nVERSION_ID=13\n' > "$root/etc/os-release"
printf 'synthetic kernel\n' > "$root/boot/vmlinuz-fixture"
printf 'synthetic initrd\n' > "$root/boot/initrd.img-fixture"
for tool in openssl flock podman; do install -D -m 0755 /dev/null "$root/usr/bin/$tool"; done
install -D -m 0755 /dev/null "$root/usr/lib/systemd/system-generators/podman-system-generator"
# Rendered ingress requires the native verifier. Keep the real builder's dependency check intact.
if grep -Eq '^(caddy\.json|qbittorrent-qbittorrent\.conf)[[:space:]]' "$bundle/site-render.tsv"; then
    for lib in libcrypt.so.1 libcrypto.so.3; do
        path=/usr/lib/x86_64-linux-gnu/$lib
        install -D -m 0644 "$path" "$root$path"
    done
fi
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
assemble() {
    "$here/build-debian13.sh" "$work/base.tar" "$bundle" 1767225600 "$1"
}
assemble "$work/first.qcow2"
sleep 2 # FAT timestamps have two-second resolution; don't hide accidental wall-clock timestamps.
assemble "$work/second.qcow2"
cmp "$work/first.qcow2" "$work/second.qcow2"
TMPDIR="$work" python3 -IB "$here/inspect-shipping.py" "$work/first.qcow2" > "$work/shipping.jsonl"
python3 -IB - "$work/shipping.jsonl" "$here/guest/site-commission.sh" <<'PY'
import hashlib, json, sys
from pathlib import Path
inventory, helper = map(Path, sys.argv[1:])
row, = [entry for entry in map(json.loads, inventory.read_text().splitlines())
        if entry.get('root', '').startswith('usr/libexec/p0/site-commission R ')]
if row['sha256'] != hashlib.sha256(helper.read_bytes()).hexdigest():
    raise SystemExit('shipping inventory does not match installed helper')
PY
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
unsquashfs -ll "$squash" var/lib/p0 > "$work/site-listing"
if grep -q 'squashfs-root/var/lib/p0/' "$work/site-listing"; then echo 'immutable root contains populated P0SITE' >&2; exit 1; fi
unsquashfs -cat "$squash" usr/libexec/p0/retired-bootstrap | cmp "$here/guest/retired-bootstrap" -
for helper in site-identity site-commission owner-access site-pki site-render site-vapid; do unsquashfs -cat "$squash" "usr/libexec/p0/$helper" | cmp "$here/guest/$helper.sh" -; done
for name in services.list volumes.tsv inputs.tsv initializers.tsv site-pki.tsv site-render.tsv site-policy.list; do
    unsquashfs -cat "$squash" "usr/share/p0/$name" | cmp "$bundle/$name" -
done
for dir in release-inputs site-templates; do
    for file in "$bundle/$dir"/*; do
        [[ -f $file ]] || continue
        unsquashfs -cat "$squash" "usr/share/p0/$dir/${file##*/}" | cmp "$file" -
    done
done
for file in "$bundle"/units/*; do
    unsquashfs -cat "$squash" "etc/containers/systemd/${file##*/}" | cmp "$file" -
done
if [[ -f $bundle/units/p0v3-vm-homeassistant.container ]]; then
    printf '[Container]\nVolume=/run/p0-recorder-boot:/run/secrets/recorder-boot:ro,rprivate\n' > "$work/recorder.conf"
    unsquashfs -cat "$squash" etc/containers/systemd/p0v3-vm-homeassistant.container.d/20-recorder.conf | cmp "$work/recorder.conf" -
fi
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

#!/usr/bin/env bash
# Offline structure and reproducibility check only. The payload is deliberately not bootable Linux.
set -euo pipefail
[[ $# == 2 ]] || { echo 'usage: test-bios-qcow2.sh RUNTIME_DIST SYSLINUX_MBR_BIN' >&2; exit 2; }
runtime=$1 mbr=$2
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
install -D -m 0644 "$mbr" "$root/usr/lib/syslinux/mbr/mbr.bin"
# The inner shell expands its own positional parameters.
# shellcheck disable=SC2016
fakeroot -- bash -eu -c '
    mknod "$1/dev/null" c 1 3
    chown -R 0:0 "$1"
    chown 123:456 "$1/usr/bin/podman"
    setcap cap_net_bind_service=ep "$1/usr/bin/podman"
    tar --numeric-owner --xattrs --xattrs-include="*" -C "$1" -cf "$2" .
' bash "$root" "$work/base.tar"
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
python3 - "$work" "$mbr" <<'PY'
import json
import pathlib
import struct
import sys

work, loader = map(pathlib.Path, sys.argv[1:])
info = json.loads((work / 'info.json').read_text())
assert info['format'] == 'qcow2' and 'backing-filename' not in info
with (work / 'root.raw').open('rb') as disk:
    mbr = disk.read(512)
    assert mbr[:440] == loader.read_bytes() and mbr[510:] == b'\x55\xaa'
    assert mbr[446] == 0x80 and mbr[450] == 0x0c and mbr[462:510] == bytes(48)
    start, count = struct.unpack_from('<II', mbr, 454)
    assert start == 2048 and (start + count) * 512 == info['virtual-size']
    disk.seek(start * 512)
    vbr = disk.read(512)
    assert vbr[3:11] == b'SYSLINUX' and vbr[510:] == b'\x55\xaa'
    assert vbr[71:90] == b'P0ROOT     FAT32   '
    assert struct.unpack_from('<II', vbr, 28) == (start, count)
    backup = struct.unpack_from('<H', vbr, 50)[0]
    disk.seek((start + backup) * 512)
    assert backup == 6 and disk.read(512) == vbr
PY
dd if="$work/root.raw" of="$work/fat.img" bs=1M skip=1 status=none
fsck.fat -n "$work/fat.img"
fat=$work/fat.img
mkdir "$work/extracted"
for name in ldlinux.sys ldlinux.c32 syslinux.cfg live/vmlinuz live/initrd.img live/filesystem.squashfs; do
    mcopy -i "$fat" "::/$name" "$work/extracted/"
done
cmp "$here/guest/syslinux.cfg" "$work/extracted/syslinux.cfg"
cmp "$root/boot/vmlinuz-fixture" "$work/extracted/vmlinuz"
cmp "$root/boot/initrd.img-fixture" "$work/extracted/initrd.img"
squash=$work/extracted/filesystem.squashfs
unsquashfs -cat "$squash" etc/fstab > "$work/fstab"
cmp "$here/guest/fstab" "$work/fstab"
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
echo 'QCOW2 offline structure, payload and byte reproducibility checks passed (no BIOS execution).'

#!/usr/bin/env bash
# Offline structure and reproducibility check; the kernel is deliberately synthetic.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: test-uefi-qcow2.sh CANONICAL_BUNDLE_DIR' >&2; exit 2; }
bundle=$(realpath -- "$1")
export LC_ALL=C TZ=UTC PATH=/usr/sbin:$PATH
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
if grep -Eq '^(caddy\.json|qbittorrent-qbittorrent\.conf)[[:space:]]' "$bundle/site-render.tsv"; then
    for lib in libcrypt.so.1 libcrypto.so.3; do
        install -D -m 0644 "/usr/lib/x86_64-linux-gnu/$lib" "$root/usr/lib/x86_64-linux-gnu/$lib"
    done
fi
# shellcheck disable=SC2016
fakeroot -- bash -eu -c '
    mknod "$1/dev/null" c 1 3
    chown -R 0:0 "$1"
    chown 123:456 "$1/usr/bin/podman"
    setcap cap_net_bind_service=ep "$1/usr/bin/podman"
    tar --numeric-owner --xattrs --xattrs-include="*" -C "$1" -cf "$2" .
' bash "$root" "$work/base.tar"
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
sleep 2
assemble "$work/second.qcow2"
cmp "$work/first.qcow2" "$work/second.qcow2"
TMPDIR="$work" python3 -IB "$here/inspect-shipping.py" "$work/first.qcow2" > "$work/shipping.jsonl"
python3 -IB - "$work/shipping.jsonl" "$here" "$root" "$bundle" <<'PY'
import hashlib, json, sys
from pathlib import Path
inventory, here, root, bundle = map(Path, sys.argv[1:])
entries = [entry for entry in map(json.loads, inventory.read_text().splitlines()) if 'path' in entry]
rows = {entry['path']:entry for entry in entries}
assert len(rows)==len(entries)
assert not {'etc/shadow-', 'etc/gshadow-', 'live/filesystem.squashfs'} & rows.keys()
assert 'var/lib/p0' in rows and not any(name.startswith('var/lib/p0/') for name in rows)
def compare(name,source):
    raw=source if isinstance(source,bytes) else source.read_bytes()
    assert rows[name]['sha256']==hashlib.sha256(raw).hexdigest(),name
compare('etc/fstab',here/'guest/fstab')
compare('boot/grub/grub.cfg',here/'guest/grub.cfg')
for item in ('vmlinuz','initrd.img'):
    path='boot/'+item+'-fixture'
    compare(path,root/path)
    assert any('Fast link dest: "'+path+'"' in line for line in rows[item]['metadata'])
compare('usr/libexec/p0/retired-bootstrap',here/'guest/retired-bootstrap')
for helper in ('site-identity','site-commission','owner-access','site-pki','site-render','site-vapid'):
    compare('usr/libexec/p0/'+helper,here/'guest'/(helper+'.sh'))
for name in ('services.list','volumes.tsv','inputs.tsv','initializers.tsv','site-pki.tsv','site-render.tsv','site-policy.list'):
    compare('usr/share/p0/'+name,bundle/name)
for directory in ('release-inputs','site-templates','units'):
    for source in (bundle/directory).glob('*'):
        prefix='etc/containers/systemd/' if directory=='units' else 'usr/share/p0/'+directory+'/'
        compare(prefix+source.name,source)
if (bundle/'units/p0v3-vm-homeassistant.container').exists():
    compare('etc/containers/systemd/p0v3-vm-homeassistant.container.d/20-recorder.conf',
            b'[Container]\nVolume=/run/p0-recorder-boot:/run/secrets/recorder-boot:ro,rprivate\n')
assert rows['dev/null']['root'].startswith('dev/null C ') and rows['dev/null']['root'].endswith(' 0 0')
assert any('Device major/minor number: 01:03 ' in line for line in rows['dev/null']['metadata'])
assert rows['usr/bin/podman']['root'].endswith(' 123 456')
assert any(line.strip()=='security.capability (20) = 01 00 00 02 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00'
           for line in rows['usr/bin/podman']['metadata'])
PY
qemu-img info --output=json -f qcow2 "$work/first.qcow2" | jq -e '.format == "qcow2" and (has("backing-filename") | not)'
qemu-img convert -f qcow2 -O raw "$work/first.qcow2" "$work/root.raw"
sfdisk --verify "$work/root.raw"
sectors=$(sfdisk --json "$work/root.raw" | jq -er '.partitiontable | select(.label == "gpt" and .sectorsize == 512 and (.partitions|map(.name)) == ["P0ESP","P0ROOT"]) | .partitions[0] | select(.start == 2048 and (.type|ascii_upcase) == "C12A7328-F81F-11D2-BA4B-00A0C93EC93B") | .size')
dd if="$work/root.raw" of="$work/fat.img" bs=512 skip=2048 count="$sectors" status=none
fsck.fat -n "$work/fat.img"
mcopy -i "$work/fat.img" ::/EFI/BOOT/BOOTX64.EFI "$work/BOOTX64.EFI"
grub-file --is-x86_64-efi "$work/BOOTX64.EFI"
echo 'QCOW2 offline structure, payload and byte reproducibility checks passed (no firmware execution).'

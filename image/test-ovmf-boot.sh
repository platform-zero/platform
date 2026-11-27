#!/usr/bin/env bash
# Exercise the production disk packager + GRUB + a real Debian kernel, not P0 services.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: test-ovmf-boot.sh DEBIAN_AMD64_VMLINUZ' >&2; exit 2; }
here=$(cd -- "$(dirname -- "$0")" && pwd)
w=$(mktemp -d)
trap 'rm -rf -- "$w"' EXIT
mkdir "$w/live" "$w/initramfs"
# A tiny PID 1 makes reaching userspace machine-checkable without embedding host initramfs data.
printf '%s\n' '#include <unistd.h>' '#include <sys/reboot.h>' \
    'int main(void) { static const char s[]="P0_OVMF_USERSPACE_OK\n"; write(1,s,sizeof(s)-1); reboot(RB_POWER_OFF); for (;;) pause(); }' |
    cc -static -s -x c - -o "$w/initramfs/init"
(cd "$w/initramfs"; printf 'init\n' | cpio --quiet -o -H newc --owner=0:0 | gzip -n > "$w/live/initrd.img")
cp "$1" "$w/live/vmlinuz"
printf 'Not a Debian rootfs; this test ends in initramfs.\n' > "$w/live/filesystem.squashfs"
"$here/make-uefi-qcow2.sh" "$w/live" 1767225600 "$w/root.qcow2"
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$w/vars.fd"
accel=tcg; [[ ! -w /dev/kvm ]] || accel=kvm
rc=0
timeout 120 qemu-system-x86_64 -machine "q35,accel=$accel" -m 512 -smp 1 -nodefaults \
    -display none -monitor none -serial "file:$w/serial" -nic none -no-reboot \
    -drive if=pflash,unit=0,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
    -drive "if=pflash,unit=1,format=raw,file=$w/vars.fd" \
    -drive "if=virtio,format=qcow2,snapshot=on,file=$w/root.qcow2" || rc=$?
if (( rc != 0 )) || ! grep -aFq P0_OVMF_USERSPACE_OK "$w/serial"; then tail -c 6000 "$w/serial" >&2; exit 1; fi
grep -aF P0_OVMF_USERSPACE_OK "$w/serial"

#!/usr/bin/env bash
# Assemble the Debian base and the canonical Quadlet bundle into a UEFI boot disk.
set -euo pipefail
[[ $# == 4 ]] || { echo 'usage: build-debian13.sh BASE_TAR BUNDLE_DIR EPOCH OUTPUT.qcow2' >&2; exit 2; }
base=$1 bundle=$2 epoch=$3 output=$4
[[ $output == *.qcow2 ]] || { echo 'output must end in .qcow2' >&2; exit 2; }

# Emulate ownership and device nodes while unpacking/repacking the pinned tar. No mounts or chroot.
if (( EUID != 0 )); then
    exec fakeroot -- "$0" "$@"
fi
export LC_ALL=C TZ=UTC
umask 022
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
python3 -IB "$here/check-databases.py" "$bundle"
python3 -IB "$here/check-payload.py" "$bundle"
python3 -IB "$here/check-input-bindings.py" "$bundle"
shopt -s nullglob
operator=("$bundle"/site-operator-*)
if (( ${#operator[@]} )); then
    [[ -f $bundle/domain.json && -f $bundle/domain-edge.json ]] || { echo 'operator package requires the domain graph' >&2; exit 2; }
fi
units=("$bundle"/units/*.container "$bundle"/units/*.network)
images=("$bundle"/images/*.oci)

work=$(mktemp -d --tmpdir="$(dirname -- "$output")" .p0-image.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
live=$work/live
mkdir -p -- "$root" "$live"
# Preserve owners, modes, device nodes and xattrs. POSIX ACLs are not part of the SquashFS root format.
tar --extract --file "$base" --numeric-owner --same-permissions --xattrs --xattrs-include='*' --directory "$root"
# Stock Debian may leave mode-000 password database backups.
rm -f -- "$root/etc/shadow-" "$root/etc/gshadow-"
install -d -m 0755 "$root/var/lib/p0" "$root/etc/containers/systemd" "$root/usr/share/p0/images"
if (( ${#units[@]} )); then install -m 0644 -- "${units[@]}" "$root/etc/containers/systemd/"; fi
if (( ${#images[@]} )); then install -m 0644 -- "${images[@]}" "$root/usr/share/p0/images/"; fi
install -m 0644 -- "$bundle"/{services.list,volumes.tsv,images.tsv,initializers.tsv,inputs.tsv,site-pki.tsv,site-render.tsv,site-policy.list} "$root/usr/share/p0/"
# Only the separately projected real-domain build gets a leaf delivery port
# and a second guest Caddy. It never receives a DNS credential in its root.
helpers=$here/guest
if [[ -e $bundle/domain.json || -e $bundle/domain-edge.json ]]; then
    helpers=$work/domain-helpers
    python3 -B "$here/domain/install.py" "$bundle" "$root" "$helpers"
fi
python3 -IB "$here/guest_layout.py" --helpers "$bundle" "$root" > "$work/selected-helpers"
selected() { grep -Fxq -- "$1" "$work/selected-helpers"; }
# The upstream profile keeps both search networks internal. The helper joins
# only the SearXNG network namespace and uses a dedicated virtio stream.
search_settings=$bundle/site-templates/searxng-settings.yml
if selected search-link; then
    catalog=$here/../compiler/src/main/resources/runtime/searxng-engines.json
    digest=$(sha256sum < "$catalog")
    grep -Fxq "# P0 search catalog: ${digest%% *}" "$search_settings"
    install -D -m 0444 "$catalog" "$root/usr/libexec/p0/searxng-engines.json"
    [[ -x $root/usr/bin/python3 && -x $root/usr/bin/nsenter && -x $root/usr/bin/setpriv && -f $bundle/units/p0v3-vm-searxng.container ]]
    install -D -m 0444 "$here/search_link.py" "$root/usr/libexec/p0/search_link.py"
    install -D -m 0755 "$here/guest/search-link.sh" "$root/usr/libexec/p0/search-link"
    install -D -m 0644 "$here/guest/p0-search-link.service" "$root/etc/systemd/system/p0-search-link.service"
fi
# Read-only provenance of schema-2 resolution, never a runtime mode switch.
if [[ -f $bundle/auth-plan.json ]]; then install -m 0444 "$bundle/auth-plan.json" "$root/usr/share/p0/"; fi
if [[ -s $bundle/site-pki.tsv || -s $bundle/site-render.tsv ]]; then
    for tool in openssl flock; do
        [[ -x $root/usr/bin/$tool ]] || { echo "PKI needs $tool; rebuild the Debian base" >&2; exit 2; }
    done
fi
# Copy only files the compiler bound to the release root. Never embed a site directory.
while IFS=$'\t' read -r name _owner _purpose _consumers source; do
    case ${source:-site} in
        site|site-pki) continue ;;
        release) dir=release-inputs ;;
        site-render)
            # The complete admitted operator projection was installed above.
            if (( ${#operator[@]} )); then continue; fi
            dir=site-templates ;;
        fresh-env) dir=site-templates ;;
        *) echo "unknown input source: $source" >&2; exit 2 ;;
    esac
    [[ $name =~ ^[a-z][a-z0-9.-]{0,79}$ ]] || { echo 'invalid release input name' >&2; exit 2; }
    [[ -f $bundle/$dir/$name && ! -L $bundle/$dir/$name ]] || { echo "missing $dir/$name" >&2; exit 2; }
    install -D -m 0444 -- "$bundle/$dir/$name" "$root/usr/share/p0/$dir/$name"
done < "$bundle/inputs.tsv"
if grep -Fxq grafana-history-handoff "$bundle/site-policy.list"; then
    [[ -d $bundle/site-grafana-templates && ${#operator[@]} == 0 ]] || { echo 'missing or incompatible Grafana handoff' >&2; exit 2; }
elif [[ -e $bundle/site-grafana-templates || -L $bundle/site-grafana-templates ]]; then
    echo 'undeclared Grafana handoff' >&2; exit 2
fi
if grep -Fxq full-stack-sso-roster "$bundle/site-policy.list"; then
    [[ -d $bundle/site-full-sso-templates && ! -L $bundle/site-full-sso-templates ]] || { echo 'missing compiled full-stack roster' >&2; exit 2; }
fi
if (( ! ${#operator[@]} )); then
    python3 -IB "$here/profiles/variants.py" "$bundle" "$root/usr/share/p0"
fi
if [[ -d $bundle/site-grafana-templates ]]; then
    CGO_ENABLED=0 GOARCH=amd64 GOOS=linux GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o "$work/grafana-people" "$here/guest/grafana-people.go"
    install -D -m 0755 "$work/grafana-people" "$root/usr/libexec/p0/grafana-people"
    install -D -m 0444 "$here/guest/grafana-handoff.sh" "$root/usr/libexec/p0/grafana-handoff"
    install -D -m 0444 "$here/tests/qualify-observability.sh" "$root/usr/libexec/p0/grafana-history-source"
fi
if grep -Fxq grafana-native-roster "$bundle/site-policy.list"; then
    [[ ! -e $root/usr/libexec/p0/grafana-people ]]
    CGO_ENABLED=0 GOARCH=amd64 GOOS=linux GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o "$work/grafana-people" "$here/guest/grafana-people.go"
    install -D -m 0755 "$work/grafana-people" "$root/usr/libexec/p0/grafana-people"
fi
if grep -Eq '^(caddy\.json|qbittorrent-qbittorrent\.conf)[[:space:]]' "$bundle/site-render.tsv"; then
    # Verifiers use Debian's libxcrypt and OpenSSL. Compile off guest; no compiler or secrets in its root.
    [[ $(uname -m) == x86_64 && -e $root/usr/lib/x86_64-linux-gnu/libcrypt.so.1 && -e $root/usr/lib/x86_64-linux-gnu/libcrypto.so.3 ]] || { echo 'native verifier needs Debian amd64 libcrypt1 and libssl3' >&2; exit 2; }
    cc -std=c11 -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wall -Wextra -Werror -Wl,-z,relro,-z,now -o "$work/site-password" "$here/guest/site-password.c" -lcrypt -lcrypto
    install -D -m 0755 "$work/site-password" "$root/usr/libexec/p0/site-password"
fi
install -D -m 0755 "$here/guest/retired-bootstrap" "$root/usr/libexec/p0/retired-bootstrap"
for helper in prepare-site fresh-env site-identity site-commission owner-access site-pki site-render site-vapid initializer guest-ready rss-token-handoff; do
    install -D -m 0755 "$here/guest/$helper.sh" "$root/usr/libexec/p0/$helper"
done
# The disposable transfer observer is transient; only its interpreter is
# required in the selected base, not an installed actor or daemon.
if grep -Fxq qbt-private-peer "$bundle/site-policy.list"; then
    [[ -x $root/usr/bin/python3 ]] && compgen -G "$root/usr/lib/python3.*/http/client.py" >/dev/null || {
        echo 'scoped qBittorrent requires the Debian Python observer base' >&2; exit 2;
    }
fi
# Only a capable base has the Python stdlib SQLite binding. Other releases
# still build and refuse NTFY1 at commissioning, not during a later boot.
if selected ntfy-original; then
    install -D -m0755 "$here/guest/ntfy_original.py" "$root/usr/libexec/p0/ntfy-original"
    install -D -m0444 "$here/guest/native-contract.json" "$root/usr/libexec/p0/ntfy-contract.json"
    install -D -m0755 "$here/guest/ntfy_observe.py" "$root/usr/libexec/p0/ntfy-observe"
fi
# Only the generated SSO decision worker gets the executable and writable socket
# directory. Caddy can connect to that socket but cannot replace it or reach LAPI.
if selected guard-decisions; then
    CGO_ENABLED=0 GOARCH=amd64 GOOS=linux GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o "$work/guard-decisions" "$helpers/guard-decisions.go"
    install -D -m0755 "$work/guard-decisions" "$root/usr/libexec/p0/guard-decisions"
    install -d "$root/usr/lib/tmpfiles.d"
    echo 'd /run/p0-decisions 0700 1000 1000 -' > "$root/usr/lib/tmpfiles.d/p0-decisions.conf"
fi
# The textfile contract is present only on the VM metrics revision. Keep the
# engine local (podman.socket stays masked) and expose only an ephemeral output.
if selected vm-metrics; then
    CGO_ENABLED=0 GOARCH=amd64 GOOS=linux GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o "$work/vm-metrics" "$here/guest/vm-metrics.go"
    install -D -m0755 "$work/vm-metrics" "$root/usr/libexec/p0/vm-metrics"
    install -m0644 "$here/guest/p0-vm-metrics."{service,timer} "$root/etc/systemd/system/"
    install -d "$root/usr/lib/tmpfiles.d"
    echo 'd /run/p0-metrics 0755 root root -' > "$root/usr/lib/tmpfiles.d/p0-vm-metrics.conf"
fi
if selected rtc-edge-ca; then
    install -D -m0755 "$here/guest/rtc-edge-ca.py" "$root/usr/libexec/p0/rtc-edge-ca"
    install -D -m0755 "$here/guest/rtc-private-media.py" "$root/usr/libexec/p0/rtc-private-media"
    svc="$root/etc/systemd/system"
    printf '%s\n' '[Unit]' 'Description=Prepare optional private RTC link' 'After=systemd-udev-trigger.service' \
        '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' 'ImportCredential=p0-rtc-lan-v1' \
        'ExecStart=/usr/libexec/p0/rtc-private-media prepare' > "$svc/p0-rtc-media-prepare.service"
    printf '%s\n' '[Unit]' 'Description=Opt-in private RTC media listener' 'After=p0v3-vm-livekit.service' \
        'Requires=p0v3-vm-livekit.service' 'ConditionFileNotEmpty=/run/p0-rtc-media/policy' \
        '[Service]' 'ExecStart=/usr/libexec/p0/rtc-private-media listen' 'NoNewPrivileges=yes' \
        > "$svc/p0-rtc-media.service"
fi
if [[ -e $bundle/tasks ]]; then
    install -D -m 0644 "$bundle/tasks/kopia.json" "$root/usr/share/p0/tasks/kopia.json"
    install -D -m 0755 "$bundle/tasks/kopia-task" "$root/usr/libexec/p0/kopia-task"
    if selected kopia-verify; then
        [[ -f $bundle/units/p0v3-vm-caddy.container && -f $bundle/units/p0v3-vm-auth-gateway.container ]]
        CGO_ENABLED=0 GOARCH=amd64 GOOS=linux GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o "$work/kopia-verify" "$helpers/kopia-verify.go"
        install -D -m 0755 "$work/kopia-verify" "$root/usr/libexec/p0/kopia-verify"
        install -D -m 0644 "$here/guest/p0-kopia-op.service" "$root/etc/systemd/system/p0-kopia-op.service"
    fi
fi
install -m 0644 "$here/guest/storage.conf" "$root/etc/containers/storage.conf"
install -m 0644 "$here/guest/fstab" "$root/etc/fstab"
system=$root/etc/systemd/system
ln -sfn /dev/null "$system/podman.socket"
install -m 0644 "$here/guest/"{p0-appliance,p0-site-prepare}.service "$system/"
install -d -m 0755 "$system/multi-user.target.wants" "$system/p0-appliance.service.d"
ln -s ../p0-appliance.service "$system/multi-user.target.wants/p0-appliance.service"
python3 -IB "$here/guest_layout.py" --install "$bundle" "$root"

if (( ${#operator[@]} )); then
    python3 -IB "$root/usr/libexec/p0/check-operator-profile" --installed "$root/usr/share/p0"
fi
kernels=("$root/boot/"vmlinuz-*)
kernel=${kernels[0]##*/vmlinuz-}
install -m 0644 "${kernels[0]}" "$live/vmlinuz"
install -m 0644 "$root/boot/initrd.img-$kernel" "$live/initrd.img"
# Kernel and initrd are on the boot media, not duplicated in the squashfs.
cpus=${P0_SQUASHFS_CPUS:-1}
[[ $cpus =~ ^([1-9]|1[0-6])$ ]] || { echo 'P0_SQUASHFS_CPUS must be 1..16' >&2; exit 2; }
env -u SOURCE_DATE_EPOCH mksquashfs "$root" "$live/filesystem.squashfs" -noappend -comp gzip -processors "$cpus" \
    -exit-on-error -mkfs-time "$epoch" -all-time "$epoch" -e boot
rm -r -- "$root"
# For an operator package the final byte check must precede publication,
# including when this assembler is called directly rather than via build.sh.
if (( $(stat -c %s "$live/filesystem.squashfs") < 4294967296 )); then
    if (( ! ${#operator[@]} )); then
        "$here/make-uefi-qcow2.sh" "$live" "$epoch" "$output"
        exit 0
    fi
    "$here/make-uefi-qcow2.sh" "$live" "$epoch" "$work/result.qcow2"
else
    # Full selections exceed FAT32's individual file size limit. Keep only the
    # EFI executable on FAT and put the live tree on a labeled ext4 partition.
    mkdir -p "$work/media/EFI/BOOT" "$work/esp/EFI/BOOT"
    mv -- "$live" "$work/media/live"
    install -m 0644 "$here/guest/grub.cfg" "$work/media/EFI/BOOT/grub.cfg"
    # $root is a GRUB variable.
    # shellcheck disable=SC2016
    printf '%s\n' 'search --no-floppy --label P0ROOT --set=root' 'set prefix=($root)/EFI/BOOT' > "$work/early.cfg"
    SOURCE_DATE_EPOCH=$epoch grub-mkimage -O x86_64-efi -p /EFI/BOOT -c "$work/early.cfg" -o "$work/esp/EFI/BOOT/BOOTX64.EFI" \
        part_gpt fat ext2 normal search search_label linux boot
    find "$work/media" "$work/esp" -exec touch -h -d "@$epoch" {} +
    mib=$((1024 * 1024)); esp_mib=64
    bytes=$(du -sb -- "$work/media" | cut -f1)
    media_mib=$(((bytes * 105 / 100 + mib - 1) / mib + 256))
    truncate -s "$((esp_mib * mib))" "$work/esp.fat"
    TZ=UTC mkfs.fat --invariant -F 32 -h 2048 -n P0ESP "$work/esp.fat"
    SOURCE_DATE_EPOCH=$epoch mcopy -i "$work/esp.fat" -sm "$work/esp/EFI" ::/
    # shellcheck source=image/boot-media.sh
    source "$here/boot-media.sh"
    make_boot_ext4 "$work/media" "$epoch" "$((media_mib * mib))" "$work/media.ext4"
    rm -r -- "${work:?}/media"
    media_start=$((esp_mib + 1))
    truncate -s "$(((media_start + media_mib + 1) * mib))" "$work/root.raw"
    printf 'label: gpt\nlabel-id: 817e8e19-a141-4dbf-b346-c22e997e1171\n\nstart=2048,size=%s,type=U,uuid=8ae96d43-ce70-4f89-90b2-d1de82464653,name="P0ESP"\nstart=%s,size=%s,type=L,uuid=b04321fd-6cc4-4f8b-b500-31bb8e2f36c9,name="P0ROOT"\n' \
        "$((esp_mib * 2048))" "$((media_start * 2048))" "$((media_mib * 2048))" |
        sfdisk --no-reread --no-tell-kernel "$work/root.raw"
    dd if="$work/esp.fat" of="$work/root.raw" bs=1M seek=1 conv=notrunc,sparse status=none
    dd if="$work/media.ext4" of="$work/root.raw" bs=1M seek="$media_start" conv=notrunc,sparse status=none
    rm -- "$work/media.ext4" "$work/esp.fat"
    qemu-img convert -m 1 -f raw -O qcow2 -o compat=1.1,cluster_size=65536,lazy_refcounts=off "$work/root.raw" "$work/result.qcow2"
fi
if (( ${#operator[@]} )); then
    chmod 0400 "$work/result.qcow2"
    python3 -B "$here/domain/install.py" --check-image "$bundle" "$work/result.qcow2"
else
    chmod 0644 "$work/result.qcow2"
fi
sync -- "$work/result.qcow2"
ln -T -- "$work/result.qcow2" "$output"
sync -- "$(dirname -- "$output")"
sha256sum -- "$output"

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
mapfile -t services < "$bundle/services.list"
for service in "${services[@]}"; do
    [[ $service =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*\.service$ ]] || { echo 'invalid service name in bundle' >&2; exit 2; }
    test -f "$bundle/units/${service%.service}.container"
done
shopt -s nullglob
operator=("$bundle"/site-operator-*)
if (( ${#operator[@]} )); then
    [[ -f $bundle/domain.json && -f $bundle/domain-edge.json ]] || { echo 'operator package requires the domain graph' >&2; exit 2; }
fi
networks=("$bundle"/units/*.network)
units=("$bundle"/units/*.container "${networks[@]}")
images=("$bundle"/images/*.oci)
site_services=("${services[@]}")
for network in "${networks[@]}"; do
    name=${network##*/}
    [[ $name =~ ^p0v3-vm-net-[a-z][a-z0-9-]{0,39}\.network$ ]] || { echo 'invalid network name in bundle' >&2; exit 2; }
    # Quadlet generates <name>-network.service. Its Podman command needs
    # the same mounted/prepared store as the containers using the network.
    site_services+=("${name%.network}-network.service")
done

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
# The upstream profile keeps both search networks internal. The helper joins
# only the SearXNG network namespace and uses a dedicated virtio stream.
search_settings=$bundle/site-templates/searxng-settings.yml
if grep -Fxsq '# P0 search: upstream-web-v2' "$search_settings"; then
    catalog=$here/../runtime/compat/resources/searxng-engines.json
    digest=$(sha256sum < "$catalog")
    grep -Fxq "# P0 search catalog: ${digest%% *}" "$search_settings"
    install -D -m 0444 "$catalog" "$root/usr/libexec/p0/searxng-engines.json"
    [[ -x $root/usr/bin/python3 && -x $root/usr/bin/nsenter && -x $root/usr/bin/setpriv && -f $bundle/units/p0v3-vm-searxng.container ]]
    install -D -m 0444 "$here/search_link.py" "$root/usr/libexec/p0/search_link.py"
    install -D -m 0755 "$here/guest/search-link.sh" "$root/usr/libexec/p0/search-link"
    install -D -m 0644 "$here/guest/p0-search-link.service" "$root/etc/systemd/system/p0-search-link.service"
    install -d "$root/etc/systemd/system/p0v3-vm-searxng.service.d"
    printf '[Unit]\nWants=p0-search-link.service\n' > "$root/etc/systemd/system/p0v3-vm-searxng.service.d/40-search-link.conf"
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
        fresh-env|site-render) dir=site-templates ;;
        *) echo "unknown input source: $source" >&2; exit 2 ;;
    esac
    [[ $name =~ ^[a-z][a-z0-9.-]{0,79}$ ]] || { echo 'invalid release input name' >&2; exit 2; }
    [[ -f $bundle/$dir/$name && ! -L $bundle/$dir/$name ]] || { echo "missing $dir/$name" >&2; exit 2; }
    install -D -m 0444 -- "$bundle/$dir/$name" "$root/usr/share/p0/$dir/$name"
done < "$bundle/inputs.tsv"
if grep -Fxq full-stack-sso-roster "$bundle/site-policy.list"; then
    [[ -d $bundle/site-full-sso-templates && ! -L $bundle/site-full-sso-templates ]] || { echo 'missing compiled full-stack roster' >&2; exit 2; }
fi
for alternate in site-mail-templates site-openbao-templates site-workplace-templates site-lane-review-templates site-full-sso-templates site-wiki-templates site-seafile-templates site-seafile-native-templates site-seafile-oidc-templates site-ntfy-templates site-search-templates site-finance-templates site-finance-native-templates site-chore-templates site-chore-native-templates site-alertmanager-templates site-forgejo-templates site-forgejo-sso-templates site-home-sso-templates site-media-sso-templates site-social-sso-templates site-board-sso-templates site-sogo-sso-templates site-sogo-templates site-localmail-templates site-prometheus-templates site-mas-templates site-element-templates site-hub-templates site-grafana-templates site-grafana-sso-templates site-erp-templates site-erp-native-templates site-transfer-sso-templates; do
    [[ -d $bundle/$alternate ]] || continue
    [[ ! -L $bundle/$alternate ]]
    names=(identity-realm.json identity-runtime.env mail-seed.json mail-users.json)
    if [[ $alternate == site-chore-templates ]]; then names+=(donetick-actor-enroll.env donetick-outsider-signup.json donetick-app-nonmember-signup.json); fi
    if [[ $alternate == site-chore-native-templates ]]; then names=(donetick-actor-enroll.env donetick-outsider-signup.json donetick-app-nonmember-signup.json); fi
    if [[ $alternate == site-forgejo-templates ]]; then names=(forgejo-migration.env); fi
    if [[ $alternate == site-home-sso-templates ]]; then names+=(homeassistant-oidc-subjects.json); fi
    if [[ $alternate == site-media-sso-templates ]]; then names+=(jellyfin-oidc-subjects.json); fi
    if [[ $alternate == site-social-sso-templates ]]; then names+=(mastodon-oidc-subjects.json); fi
    if [[ $alternate == site-board-sso-templates ]]; then names+=(planka-oidc-subjects.json); fi
    if [[ $alternate == site-sogo-sso-templates ]]; then names+=(sogo-setup.sql sogo.conf); fi
    if [[ $alternate == site-sogo-templates || $alternate == site-localmail-templates ]]; then names=(mail-seed.json mail-users.json sogo-setup.sql sogo.conf); fi
    if [[ $alternate == site-ntfy-templates ]]; then names+=(caddy.json ntfy-config.yml); fi
    if [[ $alternate == site-seafile-templates ]]; then names+=(caddy.json seafile-users.json); fi
    if [[ $alternate == site-seafile-native-templates ]]; then names=(seafile-users.json); fi
    if [[ $alternate == site-seafile-oidc-templates ]]; then names+=(seafile-users.json seafile-oidc.json); fi
    if [[ $alternate == site-finance-native-templates ]]; then names=(firefly-onboarding.env); fi
    if [[ $alternate == site-erp-native-templates ]]; then names=(erp-site-bootstrap.env); fi
    if [[ $alternate == site-erp-templates ]]; then names+=(caddy.json erp-site-bootstrap.env); fi
    if [[ $alternate == site-grafana-templates ]]; then
        names+=(caddy.json)
        CGO_ENABLED=0 GOARCH=amd64 GOOS=linux GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o "$work/grafana-people" "$here/guest/grafana-people.go"
        install -D -m 0755 "$work/grafana-people" "$root/usr/libexec/p0/grafana-people"
        install -D -m 0444 "$here/guest/grafana-handoff.sh" "$root/usr/libexec/p0/grafana-handoff"
        install -D -m 0444 "$here/tests/qualify-observability.sh" "$root/usr/libexec/p0/grafana-history-source"
    fi
    if [[ $alternate == site-hub-templates ]]; then names+=(caddy.json jupyterhub-hub-settings.json); fi
    if [[ $alternate == site-mas-templates || $alternate == site-element-templates ]]; then names+=(mas.yaml); fi
    for name in "${names[@]}"; do
        [[ -f $root/usr/share/p0/site-templates/$name && -f $bundle/$alternate/$name && ! -L $bundle/$alternate/$name ]]
        install -D -m 0444 "$bundle/$alternate/$name" "$root/usr/share/p0/$alternate/$name"
    done
done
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
if [[ -d $bundle/site-ntfy-templates && -x $root/usr/bin/python3 ]] && compgen -G "$root/usr/lib/python3.*/lib-dynload/_sqlite3*.so" >/dev/null; then
    install -D -m0755 "$here/guest/ntfy_original.py" "$root/usr/libexec/p0/ntfy-original"
    install -D -m0444 "$here/guest/native-contract.json" "$root/usr/libexec/p0/ntfy-contract.json"
    install -D -m0755 "$here/guest/ntfy_observe.py" "$root/usr/libexec/p0/ntfy-observe"
    mkdir -p "$root/etc/systemd/system/p0v3-vm-ntfy.service.d"
    printf '[Service]\nExecStartPre=/usr/libexec/p0/ntfy-original prestart /var/lib/p0\n' > "$root/etc/systemd/system/p0v3-vm-ntfy.service.d/20-ntfy-original.conf"
fi
# Only the generated SSO decision worker gets the executable and writable socket
# directory. Caddy can connect to that socket but cannot replace it or reach LAPI.
if [[ -f $bundle/units/p0v3-vm-guard-decisions.container ]]; then
    CGO_ENABLED=0 GOARCH=amd64 GOOS=linux GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o "$work/guard-decisions" "$helpers/guard-decisions.go"
    install -D -m0755 "$work/guard-decisions" "$root/usr/libexec/p0/guard-decisions"
    drop=$root/etc/containers/systemd
    install -d "$root/usr/lib/tmpfiles.d" "$drop/p0v3-vm-guard-decisions.container.d" "$drop/p0v3-vm-caddy.container.d"
    echo 'd /run/p0-decisions 0700 1000 1000 -' > "$root/usr/lib/tmpfiles.d/p0-decisions.conf"
    printf '%s\n' '[Unit]' 'After=systemd-tmpfiles-setup.service' '[Container]' \
        'Volume=/usr/libexec/p0/guard-decisions:/usr/libexec/p0/guard-decisions:ro,rprivate' \
        'Volume=/run/p0-decisions:/run/p0-decisions:rw,rprivate' > "$drop/p0v3-vm-guard-decisions.container.d/20-endpoint.conf"
    printf '%s\n' '[Unit]' 'After=systemd-tmpfiles-setup.service' '[Container]' \
        'Volume=/run/p0-decisions:/run/p0-decisions:ro,rprivate' > "$drop/p0v3-vm-caddy.container.d/20-decisions.conf"
fi
# The textfile contract is present only on the VM metrics revision. Keep the
# engine local (podman.socket stays masked) and expose only an ephemeral output.
if grep -Fqs -- '--collector.textfile.directory=/run/p0-metrics' "$bundle/units/p0v3-vm-node-exporter.container"; then
    CGO_ENABLED=0 GOARCH=amd64 GOOS=linux GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o "$work/vm-metrics" "$here/guest/vm-metrics.go"
    install -D -m0755 "$work/vm-metrics" "$root/usr/libexec/p0/vm-metrics"
    install -m0644 "$here/guest/p0-vm-metrics."{service,timer} "$root/etc/systemd/system/"
    install -d "$root/usr/lib/tmpfiles.d" "$root/etc/containers/systemd/p0v3-vm-node-exporter.container.d"
    echo 'd /run/p0-metrics 0755 root root -' > "$root/usr/lib/tmpfiles.d/p0-vm-metrics.conf"
    printf '%s\n' '[Unit]' 'Wants=p0-vm-metrics.timer' 'After=systemd-tmpfiles-setup.service' \
        '[Container]' 'Volume=/run/p0-metrics:/run/p0-metrics:ro,rprivate' \
        > "$root/etc/containers/systemd/p0v3-vm-node-exporter.container.d/20-vm-metrics.conf"
    # Full operator-capable images only. No Wants/Install link: admission of
    # periodic observation is separate from installing the offline console.
    if (( ${#operator[@]} )); then
        python3 -IB "$here/doctor/inventory.py" "$bundle" "$root/usr/share/p0/doctor-inventory.json"
        chmod 0444 "$root/usr/share/p0/doctor-inventory.json"
        install -d "$root/usr/libexec/p0/doctor" "$root/etc/containers/systemd/p0v3-vm-grafana.container.d"
        install -m0444 "$here/doctor/"{inventory,observe,history,console}.py "$root/usr/libexec/p0/doctor/"
        install -m0644 "$here/doctor/p0-doctor."{service,timer} "$root/etc/systemd/system/"
        install -m0444 "$here/doctor/stack-health.json" "$root/usr/share/p0/stack-health.json"
        printf '%s\n' '[Container]' 'Volume=/usr/share/p0/stack-health.json:/etc/grafana/p0-dashboards/health.json:ro,rprivate' \
            > "$root/etc/containers/systemd/p0v3-vm-grafana.container.d/30-doctor.conf"
    fi
fi
if [[ -f $bundle/units/p0v3-vm-homeassistant.container ]]; then
    # Site preparation owns the fresh vs returning decision. It is never
    # inferred from the existence of a user-writable application file.
    drop=$root/etc/containers/systemd/p0v3-vm-homeassistant.container.d
    install -d -m 0755 "$drop"
    printf '[Container]\nVolume=/run/p0-recorder-boot:/run/secrets/recorder-boot:ro,rprivate\n' > "$drop/20-recorder.conf"
fi
if [[ -f $bundle/units/p0v3-vm-rtc-authorizer.container ]]; then
    install -D -m0755 "$here/guest/rtc-edge-ca.py" "$root/usr/libexec/p0/rtc-edge-ca"
    drop="$root/etc/containers/systemd/p0v3-vm-rtc-authorizer.container.d"
    mkdir -p "$drop"
    printf '%s\n' '[Unit]' 'Requires=p0v3-vm-caddy.service' 'After=p0v3-vm-caddy.service' \
        '[Container]' 'Volume=/run/p0-rtc-edge/root.pem:/etc/ssl/certs/ca-certificates.crt:ro' \
        '[Service]' 'ExecStartPre=/usr/libexec/p0/rtc-edge-ca' > "$drop/20-private-edge.conf"
    install -D -m0755 "$here/guest/rtc-private-media.py" "$root/usr/libexec/p0/rtc-private-media"
    svc="$root/etc/systemd/system"
    install -d "$svc/p0-appliance.service.d" "$root/etc/containers/systemd/p0v3-vm-livekit.container.d"
    printf '%s\n' '[Unit]' 'Description=Prepare optional private RTC link' 'After=systemd-udev-trigger.service' \
        '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' 'ImportCredential=p0-rtc-lan-v1' \
        'ExecStart=/usr/libexec/p0/rtc-private-media prepare' > "$svc/p0-rtc-media-prepare.service"
    printf '%s\n' '[Unit]' 'Requires=p0-rtc-media-prepare.service' 'After=p0-rtc-media-prepare.service' \
        '[Container]' 'EnvironmentFile=/run/p0-rtc-media/sfu.env' > "$root/etc/containers/systemd/p0v3-vm-livekit.container.d/30-private-media.conf"
    printf '%s\n' '[Unit]' 'Description=Opt-in private RTC media listener' 'After=p0v3-vm-livekit.service' \
        'Requires=p0v3-vm-livekit.service' 'ConditionFileNotEmpty=/run/p0-rtc-media/policy' \
        '[Service]' 'ExecStart=/usr/libexec/p0/rtc-private-media listen' 'NoNewPrivileges=yes' \
        > "$svc/p0-rtc-media.service"
    printf '%s\n' '[Unit]' 'Requires=p0-rtc-media.service' 'After=p0-rtc-media.service' > "$svc/p0-appliance.service.d/30-rtc-media.conf"
fi
if [[ -e $bundle/tasks ]]; then
    install -D -m 0644 "$bundle/tasks/kopia.json" "$root/usr/share/p0/tasks/kopia.json"
    install -D -m 0755 "$bundle/tasks/kopia-task" "$root/usr/libexec/p0/kopia-task"
    if grep -Fqs '"v3/kopia/r1":"scoped_operator_sso"' "$bundle/auth-plan.json"; then
        [[ -f $bundle/units/p0v3-vm-caddy.container && -f $bundle/units/p0v3-vm-auth-gateway.container ]]
        CGO_ENABLED=0 GOARCH=amd64 GOOS=linux GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o "$work/kopia-verify" "$helpers/kopia-verify.go"
        install -D -m 0755 "$work/kopia-verify" "$root/usr/libexec/p0/kopia-verify"
        install -D -m 0644 "$here/guest/p0-kopia-op.service" "$root/etc/systemd/system/p0-kopia-op.service"
        drop=$root/etc/containers/systemd/p0v3-vm-caddy.container.d
        install -d "$drop"
        printf '%s\n' '[Unit]' 'Requires=p0-kopia-op.service' 'After=p0-kopia-op.service' '[Container]' \
            'Volume=/run/p0-kopia-op:/run/p0-kopia-op:ro,rprivate' > "$drop/20-kopia.conf"
    fi
fi
install -m 0644 "$here/guest/storage.conf" "$root/etc/containers/storage.conf"
install -m 0644 "$here/guest/fstab" "$root/etc/fstab"
system=$root/etc/systemd/system
ln -sfn /dev/null "$system/podman.socket"
install -m 0644 "$here/guest/"{p0-appliance,p0-site-prepare}.service "$system/"
install -d -m 0755 "$system/multi-user.target.wants" "$system/p0-appliance.service.d"
ln -s ../p0-appliance.service "$system/multi-user.target.wants/p0-appliance.service"
{
    printf '[Unit]\n'
    for service in "${services[@]}"; do
        printf 'Requires=%s\nAfter=%s\n' "$service" "$service"
    done
} > "$system/p0-appliance.service.d/10-bundle.conf"
for service in "${site_services[@]}"; do
    install -d -m 0755 "$system/$service.d"
    printf '[Unit]\nRequires=p0-site-prepare.service\nAfter=p0-site-prepare.service\n' > "$system/$service.d/10-site.conf"
done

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

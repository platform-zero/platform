#!/usr/bin/env bash
# Prepare P0SITE inputs, volumes and exact OCI images before any service starts.
set -euo pipefail
shopt -s inherit_errexit
umask 077
site=/var/lib/p0
bundle=/usr/share/p0
inputs=$site/inputs

die() { echo "p0-site: $*" >&2; exit 1; }
[[ ! -e $bundle/.updating-component && ! -L $bundle/.updating-component ]] || die 'incomplete component update; offline review required'
mountpoint -q "$site" || die 'P0SITE is not mounted'
exec {site_lock}<"$site"
flock -nx "$site_lock" || die 'site preparation is already running'
# shellcheck source=image/guest/site-identity.sh
source /usr/libexec/p0/site-identity
initialized=$(site_identity_status "$site")
if [[ $initialized == yes ]]; then site_require_storage "$site" "$bundle/volumes.tsv"; fi

# The host verifies the complete raw volume against the reviewed plan before
# boot. Never interpret a missing store as permission to import local archives.
image_store=${P0_IMAGE_STORE:-embedded}
case $image_store in
    embedded) [[ ! ${P0_IMAGE_TABLE_SHA256+x} ]] || die 'unexpected external image generation' ;;
    block-v1)
        [[ ${P0_IMAGE_TABLE_SHA256:-} =~ ^[0-9a-f]{64}$ && -s $bundle/images.tsv &&
           -f $bundle/images.tsv && ! -L $bundle/images.tsv &&
           $(sha256sum <"$bundle/images.tsv") == "$P0_IMAGE_TABLE_SHA256  -" ]] || die 'wrong image table generation'
        device=/dev/disk/by-id/virtio-p0-images
        mountdir=/run/p0-images
        conf=/etc/containers/storage.conf
        [[ -b $device && $(blockdev --getro "$device") == 1 &&
           $(blkid -s LABEL -o value "$device") == P0IMAGES ]] || die 'missing or writable P0IMAGES'
        mkdir -m 0700 "$mountdir"
        mount -t ext4 -o ro,noload,nodev,nosuid "$device" "$mountdir"
        [[ -d $mountdir/store && ! -L $mountdir/store && -f $conf && ! -L $conf ]] || die 'invalid image store'
        # All Quadlets must see the same additional store. Only override the
        # stock config for this boot, not a persistent file on a restored site.
        ( set -C; { cat "$conf"; printf '\n[storage.options]\nadditionalimagestores=["/run/p0-images/store"]\n'; } >/run/p0-images.conf )
        mount --bind /run/p0-images.conf "$conf"
        mount -o remount,bind,ro /run/p0-images.conf "$conf"
        # Reject incomplete releases before creating site credentials. An empty
        # probe graph prevents local images on a restored site masking a gap.
        probe=/run/p0-image-check
        mkdir -m 0700 "$probe"
        sed -e 's|^graphroot = .*|graphroot = "/run/p0-image-check/graph"|' \
            -e 's|^runroot = .*|runroot = "/run/p0-image-check/run"|' "$conf" >"$probe/storage.conf"
        while IFS=$'\t' read -r archive image; do
            [[ $archive =~ ^[a-z][a-z0-9-]{0,39}\.oci$ && $image =~ ^[a-f0-9]{64}$ ]] || die 'invalid image table'
            [[ $(CONTAINERS_STORAGE_CONF="$probe/storage.conf" podman image inspect --format '{{.Id}}' "$image" </dev/null) == "$image" ]] || die 'incomplete image release'
        done <"$bundle/images.tsv"
        ;;
    *) die 'unknown image store mode' ;;
esac

private_dir() {
    [[ ! -L $1 ]] || die "unexpected symlink: $1"
    install -d -m 0700 -o "$2" -g "$3" -- "$1"
}
private_dir "$inputs" 0 0
private_dir "$site/volumes" 0 0

volume_row=$'^([a-zA-Z0-9][a-zA-Z0-9_.-]*)\t([0-9]+)\t([0-9]+)$'
while IFS= read -r row || [[ -n $row ]]; do
    [[ $row =~ $volume_row ]] || die 'invalid volume row in canonical bundle'
    volume=$site/volumes/${BASH_REMATCH[1]}
    private_dir "$volume" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
done < "$bundle/volumes.tsv"

container_value() {
    awk -v key="$2" '
        /^\[/ { container = ($0 == "[Container]") }
        container && index($0, key "=") == 1 { sub(/^[^=]*=/, ""); print; exit }
    ' "/etc/containers/systemd/${1%.service}.container"
}
container_owner() {
    local user group
    user=$(container_value "$1" User)
    group=$(container_value "$1" Group)
    [[ $user =~ ^[0-9]+(:[0-9]+)?$ ]] || die 'expected a numeric canonical container user'
    if [[ $user == *:* ]]; then group=${user#*:}; fi
    user=${user%%:*}
    group=${group:-$user}
    [[ $group =~ ^[0-9]+$ ]] || die 'expected a numeric canonical container group'
    printf '%s:%s\n' "$user" "$group"
}

# Publish complete input files atomically; never replace an existing site input.
tmp=
trap 'if [[ -n $tmp ]]; then rm -f -- "$tmp"; fi' EXIT
# shellcheck source=image/guest/fresh-env.sh
source /usr/libexec/p0/fresh-env

ensure_credential() {
    local name=$1 key=$2 value path=$inputs/$1
    if [[ ! -e $path && ! -L $path ]]; then
        [[ $initialized == no && ! -e $inputs/valkey.acl && ! -L $inputs/valkey.acl ]] || die "missing master credential: $name"
        value=$(od -An -v -tx1 -N32 /dev/urandom | tr -d '[:space:]')
        install_input "$name" 0:0 <<<"$key=$value"
    else
        install_input "$name" 0:0 </dev/null
    fi
    [[ -s $path ]] || die "empty master credential: $name"
}
credential_value() {
    local value
    value=$(<"$inputs/$1")
    [[ $value == "$2="?* ]] || die "expected a single $2 assignment in $1 to initialize Valkey ACL"
    value=${value#*=}
    [[ $value != *$'\n'* ]] || die "expected a single $2 assignment in $1 to initialize Valkey ACL"
    printf '%s' "$value"
}
acl_hash() {
    local result
    result=$(sha256sum)
    printf '%s' "${result%% *}"
}

# These are operator bindings for this site only. Other canonical products
# need their own bindings for inputs; the image import below is independent.
prepare_caddy() {
    local caddy_owner
    caddy_owner=$(container_owner p0v3-vm-caddy.service)
    install_input caddy.env 0:0 <<'EOF'
# Use the image's native Caddy environment defaults.
EOF
    install_input caddy.json "$caddy_owner" <<'EOF'
{
  "admin": {"listen": "127.0.0.1:2019"},
  "apps": {"http": {"servers": {"site": {
    "listen": [":8080"],
    "routes": [{
      "match": [{"path": ["/"]}],
      "handle": [{"handler": "static_response", "body": "P0 canonical slice"}]
    }]
  }}}}
}
EOF
}

prepare_valkey() {
    local valkey_owner health app
    valkey_owner=$(container_owner p0v3-vm-valkey.service)
    install_input valkey.conf "$valkey_owner" <<'EOF'
bind 0.0.0.0
protected-mode yes
port 6379
dir /data
appendonly yes
appendfsync always
no-appendfsync-on-rewrite no
aof-load-truncated no
save ""
aclfile /etc/valkey/users.acl
EOF
    ensure_credential valkey-health.env VALKEY_HEALTH_PASSWORD
    ensure_credential valkey-app.env VALKEY_APP_PASSWORD
    if [[ ! -e $inputs/valkey.acl && ! -L $inputs/valkey.acl ]]; then
        health=$(credential_value valkey-health.env VALKEY_HEALTH_PASSWORD)
        app=$(credential_value valkey-app.env VALKEY_APP_PASSWORD)
        install_input valkey.acl "$valkey_owner" < <(valkey_acl "$health" "$app")
    else
        install_input valkey.acl "$valkey_owner" </dev/null
    fi
}
valkey_acl() {
    printf 'user default reset off\n'
    printf 'user health reset on #%s -@all +ping\n' "$(printf '%s' "$1" | acl_hash)"
    printf 'user app reset on #%s ~p0:* -@all +get +set\n' "$(printf '%s' "$2" | acl_hash)"
}
# Full-profile edge and cache bindings require their real providers. Do not
# substitute standalone ingress/ACL defaults for unprovisioned shared grants.
if [[ -f /etc/containers/systemd/p0v3-vm-caddy.container ]] &&
    ! grep -q '^identity-web-key\.pem[[:space:]]' "$bundle/inputs.tsv" &&
    ! grep -q '^caddy\.json[[:space:]].*site-render$' "$bundle/inputs.tsv"; then prepare_caddy; fi
if [[ -f /etc/containers/systemd/p0v3-vm-valkey.container && ! -s $bundle/initializers.tsv ]]; then prepare_valkey; fi
# Only an explicit local choice may start actor/consent-bound provisioning. The optional
# firmware credential carries nonsecret site policy, never a password or private key.
if [[ -s $bundle/site-policy.list ]]; then
    provided=${CREDENTIALS_DIRECTORY:-/run/credentials/p0-site-prepare.service}/p0-commission-v1
    if [[ -e $provided || -L $provided ]]; then
        [[ -f $provided && ! -L $provided ]] || die 'unsafe commissioning policy credential'
        /usr/libexec/p0/site-commission enroll "$site" "$bundle/site-policy.list" < "$provided"
    fi
    selected_profile=$(/usr/libexec/p0/site-commission profile "$site" "$bundle/site-policy.list")
    active_requirements=$bundle/site-policy.list
    if [[ $selected_profile == operator-only-sso-v1 ]]; then active_requirements=$bundle/site-operator-policy.list; fi
    for profile in mas-roster element-roster; do
        if grep -Fxq "$profile" "$active_requirements"; then
            [[ $(/usr/libexec/p0/site-commission value "$site" "$profile") == enrolled ]] || die 'chat image requires its original enrollment'
        fi
    done
fi
# Issue fresh identities (or verify their original custody and outputs) before checking readiness.
/usr/libexec/p0/site-pki "$site" "$bundle" "$initialized"
/usr/libexec/p0/site-render "$site" "$bundle" "$initialized"
missing=()
while IFS=$'\t' read -r file owner purpose consumers source; do
    [[ $file =~ ^[a-z][a-z0-9.-]{0,79}$ && $owner =~ ^[a-z][a-z0-9-]{0,39}$ &&
       ( $purpose == RUNTIME || $purpose == BOOTSTRAP ) && -n $consumers ]] || die 'invalid input row in canonical bundle'
    case ${source:-site} in
        release) [[ -f $bundle/release-inputs/$file && ! -L $bundle/release-inputs/$file ]] || die "missing release input: $file"; continue ;;
        fresh-env) prepare_fresh_env "$file" ;;
        site|site-pki|site-render) ;;
        *) die "unknown source for input $file: $source" ;;
    esac
    # The RSS ledger is an output, not a site seed. Its ordered handoff runs
    # between native issuance and adoption. A restored daemon still asserts it.
    if [[ $file == mastodon-rss-tokens.json && $owner == mastodon-rss-publisher &&
          -f /etc/containers/systemd/p0v3-vm-mastodon-rss-account-bootstrap.container ]]; then continue; fi
    # Completed one-shots never require their retired bootstrap inputs.
    if [[ $purpose == RUNTIME && ( ! -f $inputs/$file || -L $inputs/$file ) ]]; then missing+=("$file"); fi
done < "$bundle/inputs.tsv"
(( ${#missing[@]} == 0 )) || die "unprovisioned runtime site inputs: ${missing[*]}"

if [[ -f $bundle/tasks/kopia.json ]]; then private_dir "$site/kopia-staging" 0 0; fi
if [[ -s $bundle/initializers.tsv ]]; then
    journal=$site/initializers
    private_dir "$journal" 0 0
    if [[ $initialized == no ]]; then
        # Publish the exact authorized set before committing site identity. Existing
        # sites without a plan (or with a different plan) must not acquire new jobs.
        install_site_file "$journal/plan.tsv" 0:0 < "$bundle/initializers.tsv"
        sync -f "$journal"
    fi
    [[ -f $journal/plan.tsv && ! -L $journal/plan.tsv ]] || die 'missing original initializer plan'
    cmp -s -- "$journal/plan.tsv" "$bundle/initializers.tsv" || die 'initializer plan differs from the original site'
fi
# Commit inputs before durably pinning the original UUID. Refuse a partial publication on reboot.
if [[ $initialized == no ]]; then sync -f "$inputs"; fi
ntfy_roster=off
if [[ -e $site/commission.policy ]]; then ntfy_roster=$(/usr/libexec/p0/site-commission value "$site" ntfy-roster); fi
if [[ $ntfy_roster:$initialized == enrolled:no ]]; then
    mkdir -m0700 -- "$site/ntfy-original"
    sha256sum < "$site/commission.policy" | cut -c1-64 | tr -d '\n' > "$site/ntfy-original/authorized"
    chmod 0400 "$site/ntfy-original/authorized"; sync -f "$site"
    mkdir -m0700 -- /run/p0-ntfy-install
    install -m0400 -- "$site/ntfy-original/authorized" /run/p0-ntfy-install/fresh
fi
site_identity_commit "$site" "$initialized"
sync -f "$site"
if [[ -f /etc/containers/systemd/p0v3-vm-homeassistant.container ]]; then
    # Non-secret, root-owned and volatile. A returning site never obtains
    # first-start permission just because an application file disappeared.
    case $initialized in
        yes) printf 'return\n' ;;
        no) printf 'install\n' ;;
        *) die 'invalid recorder startup phase' ;;
    esac | install -o 0 -g 0 -m 0444 /dev/stdin /run/p0-recorder-boot
fi

# Quadlet uses exact config IDs; do not re-import an image already present
# at the recorded ID on reboot or a whole-site restore.
imported=0
while IFS=$'\t' read -r archive image; do
    [[ $archive =~ ^[a-z][a-z0-9-]{0,39}\.oci$ && $image =~ ^[a-f0-9]{64}$ &&
        ( $image_store == block-v1 || -f $bundle/images/$archive ) ]] || die 'invalid image row in canonical bundle'
    if [[ $image_store == block-v1 ]]; then
        [[ $(podman image inspect --format '{{.Id}}' "$image" </dev/null) == "$image" ]] || die 'required image missing from P0IMAGES'
    elif ! podman image exists "$image"; then
        podman pull --quiet "oci-archive:$bundle/images/$archive"
        podman image exists "$image" || die "expected config is not present for $archive"
        # Only disposable observers need this volatile postcondition. Never
        # count the start of a pull, its byte traffic, or a cache hit.
        if [[ ${P0_IMPORT_WATCH:-} == 1 ]]; then
            (( ++imported ))
            printf '%s\n' "$imported" >/run/p0-import-count.new
            mv -T /run/p0-import-count.new /run/p0-import-count
        fi
    fi
done < "$bundle/images.tsv"

# The pre-commit lifecycle is authoritative. A partial INSTALL now has a
# site-id and cannot re-enter the constructor. Never call it from RESTORE.
case $ntfy_roster:$initialized in
    off:*) [[ ! -e $site/ntfy-original && ! -L $site/ntfy-original ]] || die 'foreign ntfy fixture';;
    enrolled:no) /usr/libexec/p0/ntfy-original install "$site" "$bundle";;
    enrolled:yes) /usr/libexec/p0/ntfy-original verify "$site" "$bundle";;
    *) die 'invalid ntfy lifecycle';;
esac

# The CA reporter writes history only on this prepared site. This volatile
# identity copy authorizes no client, enrollment, or disruptive operation.
install -m0400 "$site/site-id" /run/p0-ca-site

# Volatile admission for the disposable CA observer, never on an existing disk.
if [[ $initialized == no && -f /opt/ca/qualification/journey_core/fresh.py ]]; then
    install -m0400 "$site/site-id" /run/p0-ca-first-boot
fi

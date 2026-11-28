#!/usr/bin/env bash
# Site bindings for the standalone canonical Caddy + Valkey VM.
set -euo pipefail
shopt -s inherit_errexit
umask 077
site=/var/lib/p0
bundle=/usr/share/p0
inputs=$site/inputs
site_id=$site/site-id

die() { echo "p0-site: $*" >&2; exit 1; }
mountpoint -q "$site" || die 'P0SITE is not mounted'
initialized=no
if [[ -e $site_id || -L $site_id ]]; then initialized=yes; fi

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
    if [[ $initialized == no && -n $(find "$volume" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
        initialized=yes
    fi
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
install_site_file() {
    local path=$1 owner=$2
    [[ ! -L $path ]] || die "unexpected symlink: $path"
    if [[ ! -e $path ]]; then
        tmp=$(mktemp -- "${path%/*}/.init.XXXXXXXX")
        tee "$tmp" >/dev/null
        chmod 0400 "$tmp"
        chown "$owner" "$tmp"
        ln -T -- "$tmp" "$path"
        rm -f -- "$tmp"
        tmp=
    fi
    [[ -f $path ]] || die "invalid site file: $path"
    chmod 0400 "$path"
    chown "$owner" "$path"
}
install_input() { install_site_file "$inputs/$1" "$2"; }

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
appendfsync everysec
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
if [[ -f /etc/containers/systemd/p0v3-vm-caddy.container ]]; then prepare_caddy; fi
if [[ -f /etc/containers/systemd/p0v3-vm-valkey.container ]]; then prepare_valkey; fi
# Commit the inputs before recording the site identity and starting services.
if [[ ! -e $site_id ]]; then sync -f "$inputs"; fi
install_site_file "$site_id" 0:0 </proc/sys/kernel/random/uuid
sync -f "$site"

# Quadlet uses exact OCI config IDs, so archives need no tags or service-to-image map.
shopt -s nullglob
for archive in "$bundle"/images/*.oci; do
    podman pull --quiet "oci-archive:$archive"
done
while IFS= read -r service || [[ -n $service ]]; do
    [[ $service =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*\.service$ ]] || die 'invalid service name in bundle'
    image=$(container_value "$service" Image)
    [[ -n $image ]] || die "missing image reference for $service"
    podman image exists "$image" || die "image not present for $service"
done < "$bundle/services.list"

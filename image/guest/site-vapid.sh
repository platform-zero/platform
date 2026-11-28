#!/bin/bash
# P0SITE Mastodon VAPID custody. The caller holds the site-render lock.
# This is not an import or rotation tool. Redirect public/private to the template.
set +ax
set -euo pipefail
shopt -s nullglob dotglob
umask 077
export LC_ALL=C

die() { printf 'p0-site-vapid: %s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 && $# -ge 2 ]] || die 'expected root and arguments: SITE init yes|no, or SITE public|private'
case $2 in
    init) [[ $# == 3 && ( $3 == yes || $3 == no ) ]] || die 'expected init yes|no' ;;
    public|private) [[ $# == 2 ]] || die 'unexpected output arguments' ;;
    *) die 'invalid operation' ;;
esac
operation=$2
if [[ -L $1 ]] || ! site=$(realpath -e -- "$1") || ! lexical=$(realpath -es -- "$1") ||
    [[ ! -d $site || $site != "$lexical" ]]; then die 'unsafe site root'; fi
site_mode=$(stat -c '%a' -- "$site")
if [[ $(stat -c '%u' -- "$site") != 0 ]] || (( 8#$site_mode & 0022 )); then die 'unsafe site root permissions'; fi
custody=$site/site-vapid key=$site/site-vapid/key.pem receipt=$site/site-vapid/key.sha256

private_file() {
    [[ ! -L $1 && -f $1 && $(stat -c '%u:%g:%a:%h' -- "$1") == 0:0:400:1 ]]
}

# Normalize to named-curve SEC1 DER after checking the key pair. Enforce the
# complete P-256 structure (including OID, fixed-width scalar and 04 point
# prefix), not just byte counts or the OpenSSL human-readable key dump.
read_key() {
    local +x der
    local p256='^30770201010420([a-f0-9]{64})a00a06082a8648ce3d030107a144034200(04[a-f0-9]{128})$'
    openssl pkey -in "$key" -passin pass: -check -noout >/dev/null 2>&1 || die 'invalid VAPID key'
    der=$(openssl ec -in "$key" -passin pass: -outform DER -param_enc named_curve -conv_form uncompressed 2>/dev/null |
        od -An -v -tx1 | tr -d '[:space:]') || die 'cannot read VAPID key'
    [[ $der =~ $p256 ]] || die 'expected a P-256 VAPID key'
    scalar=${BASH_REMATCH[1]} point=${BASH_REMATCH[2]}
}

key_digest() { sha256sum < "$key"; }
# Do not inherit export attributes for variables that may hold key bytes.
unset scalar point
if [[ ! -e $custody && ! -L $custody ]]; then
    [[ $operation == init && $3 == no ]] || die 'missing original VAPID custody'
    # Reserve and persist the directory before issuing anything. An interrupted
    # attempt leaves a claim that later invocations must not silently complete.
    mkdir -m 0700 -- "$custody"
    sync -f -- "$site"
    (umask 377; set -C; openssl ecparam -name prime256v1 -genkey -noout > "$key" 2>/dev/null) || die 'cannot issue VAPID key'
    private_file "$key" || die 'unsafe new VAPID key'
    read_key
    sync -f -- "$custody"
    (umask 377; set -C; key_digest > "$receipt") || die 'cannot record VAPID custody'
    sync -f -- "$custody"
fi

[[ ! -L $custody && -d $custody && $(stat -c '%u:%g:%a' -- "$custody") == 0:0:700 ]] || die 'unsafe VAPID custody directory'
if ! private_file "$key" || ! private_file "$receipt"; then die 'missing or unsafe VAPID custody file'; fi
entries=("$custody"/*)
[[ ${#entries[@]} == 2 ]] || die 'unexpected VAPID custody entries'
key_digest | cmp -s -- "$receipt" - || die 'VAPID key differs from original custody'
read_key

emit() {
    local +x hex bytes i
    hex=$1 bytes=''
    for ((i=0; i<${#hex}; i+=2)); do bytes+="\\x${hex:i:2}"; done
    printf '%b' "$bytes" | openssl base64 -A | tr '+/' '-_' | tr -d '='
}
case $operation in
    public) emit "$point" ;;
    private) emit "$scalar" ;;
esac

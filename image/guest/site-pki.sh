#!/bin/bash
# Provision internal server identities from the compiled manifest. No host trust changes, network,
# guest JVM, or private release payload. Caller has mounted P0SITE and checked the site lifecycle.
set -euo pipefail
umask 077
export LC_ALL=C
site=${1:?site root} bundle=${2:?release root} initialized=${3:?site lifecycle}
die() { echo "p0-site-pki: $*" >&2; exit 1; }
[[ $initialized == yes || $initialized == no ]] || die 'invalid lifecycle'
inputs=$site/inputs
plan=$bundle/site-pki.tsv
[[ -f $plan && ! -L $plan ]] || die 'missing site PKI plan'
present() { [[ -e $1 || -L $1 ]]; }
safe_dir() { [[ -d $1 && ! -L $1 && $(stat -c '%u:%g:%a' -- "$1") == 0:0:700 ]] || die "invalid private directory: $1"; }
regular() {
    [[ -f $1 && ! -L $1 && -s $1 && $(stat -c '%h:%u:%g:%a' -- "$1") == "1:$2:$3" ]] || die "missing or unsafe file: $1"
}
safe_dir "$inputs"
# Lock a directory inode on the actual writable site, never a replaceable lockfile.
exec {lock}<"$inputs"; flock -x "$lock"
declare -A hosts names roles owners
row=$'^([a-z][a-z0-9-]{0,39})\t(ca|cert|key)\t([a-z][a-z0-9.-]{0,75}\\.pem)\t([0-9]+:[0-9]+)$'
while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ $row ]] || die 'invalid PKI recipe row'
    host=${BASH_REMATCH[1]} role=${BASH_REMATCH[2]} name=${BASH_REMATCH[3]} owner=${BASH_REMATCH[4]}
    [[ ! -v names[$name] && ( $role == key || $owner == 0:0 ) ]] || die "invalid PKI binding: $name"
    hosts[$host]=1; names[$name]=$host; roles[$name]=$role; owners[$name]=$owner
done < "$plan"
# All and only the declared site-pki outputs may be published into inputs/.
declare -A declared
while IFS=$'\t' read -r name _owner purpose _consumers source; do
    [[ $source == site-pki ]] || continue
    [[ $purpose == RUNTIME && -v names[$name] && ! -v declared[$name] ]] || die "unbound or duplicate PKI input: $name"
    declared[$name]=1
done < "$bundle/inputs.tsv"
for name in "${!names[@]}"; do [[ -v declared[$name] ]] || die "undeclared PKI input: $name"; done
[[ -s $plan ]] || exit 0
base=$site/pki
if ! present "$base"; then
    [[ $initialized == no ]] || die 'missing original site PKI custody'
    mkdir -m 0700 -- "$base"
fi
safe_dir "$base"
key_id() { openssl pkey -in "$1" -pubout | sha256sum; }
cert_id() { openssl x509 -in "$1" -pubkey -noout | sha256sum; }
check_pair() {
    local cert key
    cert=$(cert_id "$1"); key=$(key_id "$2")
    [[ $cert == "$key" ]] || die "key does not match certificate: $1"
}
for host in "${!hosts[@]}"; do
    dir=$base/$host; fresh=no
    if ! present "$dir"; then
        [[ $initialized == no ]] || die "missing existing authority: $host"
        for name in "${!names[@]}"; do
            if [[ ${names[$name]} == "$host" ]] && present "$inputs/$name"; then die "refusing to replace or adopt existing $name"; fi
        done
        # This directory is the durable claim. If power fails before 'complete', never replay issuance.
        mkdir -m 0700 -- "$dir"; sync -f "$base"; fresh=yes
        (
            cd -- "$dir"
            openssl req -x509 -newkey rsa:3072 -noenc -sha256 -days 3650 -subj "/CN=p0-private-$host-ca" \
                -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
                -keyout ca-key.pem -out ca.pem
            openssl req -new -newkey rsa:3072 -noenc -sha256 -subj "/CN=$host" -keyout key.pem -out request
            printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' \
                'extendedKeyUsage=serverAuth' "subjectAltName=DNS:$host" > extensions
            openssl x509 -req -in request -CA ca.pem -CAkey ca-key.pem -set_serial "0x$(openssl rand -hex 16)" \
                -days 365 -sha256 -extfile extensions -out cert.pem
            rm -- request extensions; chmod 0400 -- ca-key.pem ca.pem key.pem cert.pem
        )
    else
        safe_dir "$dir"; regular "$dir/complete" 0:0 400
    fi
    for f in ca-key.pem ca.pem cert.pem key.pem; do regular "$dir/$f" 0:0 400; done
    check_pair "$dir/ca.pem" "$dir/ca-key.pem"; check_pair "$dir/cert.pem" "$dir/key.pem"
    openssl verify -x509_strict -check_ss_sig -trusted "$dir/ca.pem" -purpose sslserver -verify_hostname "$host" "$dir/cert.pem" >/dev/null
    for name in "${!names[@]}"; do
        [[ ${names[$name]} == "$host" ]] || continue
        source=$dir/${roles[$name]}.pem; mode=444; [[ ${roles[$name]} != key ]] || mode=400
        owner=${owners[$name]}; path=$inputs/$name
        if [[ $fresh == yes ]]; then
            # Directory is root-only, link is no-clobber, and permissions are set before publication.
            tmp=$(mktemp "$inputs/.pki.XXXXXXXX"); trap 'rm -f -- "$tmp"' EXIT
            install -m "$mode" -o "${owner%:*}" -g "${owner#*:}" -- "$source" "$tmp"
            ln -T -- "$tmp" "$path"; rm -- "$tmp"; trap - EXIT
        fi
        regular "$path" "$owner" "$mode"
        cmp -s -- "$source" "$path" || die "site input differs from original issuance: $name"
    done
    if [[ $fresh == yes ]]; then
        sync -f "$site"; printf 'issued\n' > "$dir/complete"; chmod 0400 "$dir/complete"; sync -f "$dir"
    fi
done

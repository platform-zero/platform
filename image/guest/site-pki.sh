#!/bin/bash
# Issue and verify site-only PKI. Caller has mounted P0SITE and checked its lifecycle.
set -euo pipefail
shopt -s inherit_errexit
umask 077
export LC_ALL=C
site=${1:?site root} bundle=${2:?release root} initialized=${3:?site lifecycle}
site=$(realpath -s -- "$site")
inputs=$site/inputs; base=$site/pki; plan=$bundle/site-pki.tsv
claim=$inputs/.pki-started; complete=$base/.complete

die() { echo "p0-site-pki: $*" >&2; exit 1; }
present() { [[ -e $1 || -L $1 ]]; }
safe_dir() { [[ -d $1 && ! -L $1 && $(stat -c '%u:%g:%a' -- "$1") == 0:0:700 ]] || die "invalid private directory: $1"; }
regular() {
    [[ -f $1 && ! -L $1 && -s $1 && $(stat -c '%h:%u:%g:%a' -- "$1") == "1:$2:$3" ]] || die "missing or unsafe file: $1"
}
text_file() {
    [[ -f $1 && ! -L $1 ]] || die "invalid manifest: $1"
    local _manifest
    if IFS= read -r -d '' _manifest < "$1"; then die "NUL in manifest: $1"; fi
}
[[ $initialized == yes || $initialized == no ]] || die 'invalid lifecycle'

slug='[a-z][a-z0-9-]{0,39}'
filename='[a-z][a-z0-9.-]{0,79}'
common_name='[a-zA-Z0-9_:@.-]{1,64}'
label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
hostname="$label(\.$label)*"
number='(0|[1-9][0-9]{0,9})'
ref="(ca|cert|key):$slug"
tab=$'\t'
identity_row="^identity$tab($slug)$tab($slug|-)$tab($common_name)$tab(server|client|node|sign)$tab(-|$hostname(,$hostname)*)$"
output_row="^output$tab($filename)$tab($ref(,$ref)*)$tab($number:$number)$tab(RUNTIME|BOOTSTRAP)$"
input_row="^($filename)$tab($slug)$tab(RUNTIME|BOOTSTRAP)$tab($slug(,$slug)*)($tab($slug))?$"

declare -A authority cn usage=() dns authorities dirs custody sources owners purposes declared bootstrap
if present "$plan"; then
    text_file "$plan"
    while IFS= read -r line || [[ -n $line ]]; do
        if [[ $line =~ $identity_row ]]; then
            IFS=$'\t' read -r _ id auth subject kind names <<< "$line"
            [[ ! -v 'usage[$id]' ]] || die "duplicate identity: $id"
            if [[ $kind == sign ]]; then
                [[ $auth == - && $names == - ]] || die "signing key cannot have an authority or DNS SANs: $id"
            else
                [[ $auth != - && $subject != - ]] || die "missing authority or CN: $id"
                authorities[$auth]=1; dirs[$auth]=1
                custody[$auth/ca.pem]=1; custody[$auth/ca-key.pem]=1; custody[$id/cert.pem]=1
                if [[ $names != - ]]; then
                    seen=,
                    IFS=, read -ra list <<< "$names"
                    for name in "${list[@]}"; do
                        [[ ${#name} -le 253 && $seen != *",${name,,},"* ]] || die "invalid or duplicate DNS SAN: $name"
                        seen+=${name,,},
                    done
                fi
            fi
            authority[$id]=$auth; cn[$id]=$subject; usage[$id]=$kind; dns[$id]=$names
            dirs[$id]=1; custody[$id/key.pem]=1
        elif [[ $line =~ $output_row ]]; then
            IFS=$'\t' read -r _ name refs owner purpose <<< "$line"
            [[ ! -v 'sources[$name]' ]] || die "duplicate output: $name"
            (( ${owner%:*} <= 4294967294 && ${owner#*:} <= 4294967294 )) || die "invalid numeric owner: $owner"
            sources[$name]=$refs; owners[$name]=$owner; purposes[$name]=$purpose
        else
            die 'invalid PKI recipe row'
        fi
    done < "$plan"
fi

for name in "${!sources[@]}"; do
    IFS=, read -ra list <<< "${sources[$name]}"
    seen=,
    for item in "${list[@]}"; do
        [[ $seen != *",$item,"* ]] || die "duplicate output reference: $item"
        seen+=$item,
        id=${item#*:}
        case $item in
            ca:*) [[ -v 'authorities[$id]' ]] || die "unknown authority reference: $item" ;;
            cert:*) [[ -v 'usage[$id]' && ${usage[$id]} != sign ]] || die "unknown certificate reference: $item" ;;
            key:*) [[ -v 'usage[$id]' && ${#list[@]} == 1 ]] || die "unknown key or key in bundle: $item" ;;
        esac
    done
done

# All and only site-pki inputs must have an output with the same purpose.
if present "$bundle/inputs.tsv"; then
    text_file "$bundle/inputs.tsv"
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ $input_row ]] || die 'invalid input manifest row'
        IFS=$'\t' read -r name _ purpose consumers source <<< "$line"
        [[ ! -v 'declared[$name]' ]] || die "duplicate input: $name"
        declared[$name]=${source:-site}
        [[ $source == site-pki ]] || continue
        [[ ${purposes[$name]:-} == "$purpose" ]] || die "unbound or mismatched PKI input: $name"
        if [[ $purpose == BOOTSTRAP ]]; then bootstrap[$name]=$consumers; fi
    done < "$bundle/inputs.tsv"
fi
for name in "${!sources[@]}"; do
    [[ ${declared[$name]:-} == site-pki ]] || die "undeclared PKI output: $name"
done
(( ${#usage[@]} )) || exit 0

[[ -d $site && $(realpath -e -- "$site") == "$site" ]] || die 'invalid or symlinked site directory'
safe_dir "$inputs"
# Lock the directory inode on the writable site, not a replaceable lockfile.
exec {lock}<"$inputs"; flock -x "$lock"

# A new engine issuance has a write-ahead claim independent of the custody tree.
# Bind the recipe (row order does not matter) and the bootstrap consumer mapping.
# This is not a rotation, profile expansion, or output-rematerialization tool.
recipe_hash() {
    {
        sort -- "$plan"
        for name in "${!bootstrap[@]}"; do printf 'bootstrap\t%s\t%s\n' "$name" "${bootstrap[$name]}"; done | sort
    } | sha256sum
}
receipt=$(recipe_hash)
tmp=
trap 'if [[ -n $tmp ]]; then rm -f -- "$tmp"; fi' EXIT
publish() {
    local path=$1 owner=$2 mode=$3
    tmp=$(mktemp -- "${path%/*}/.pki.XXXXXXXX")
    tee "$tmp" >/dev/null
    chown -- "+${owner%:*}:+${owner#*:}" "$tmp"
    chmod -- "$mode" "$tmp"
    ln -T -- "$tmp" "$path"
    rm -- "$tmp"; tmp=
}

fresh=no; legacy=no
if present "$claim"; then
    regular "$claim" 0:0 400
    cmp -s -- "$claim" <(printf '%s\n' "$receipt") || die 'PKI recipe differs from original site'
    safe_dir "$base"; regular "$complete" 0:0 400
elif present "$base"; then
    # 3fc9bdf put the sole issuer and server pair in the same postgres
    # directory. Verify it in place, with no rewrite or adoption of other layouts.
    safe_dir "$base"
    children=("$base"/* "$base"/.[!.]* "$base"/..?*)
    for path in "${children[@]}"; do
        if present "$path" && [[ $path != "$base/postgres" ]]; then die 'unrecognized PKI custody without engine claim'; fi
    done
    [[ ${#usage[@]} == 1 && ${usage[postgres]:-} == server && ${authority[postgres]} == postgres &&
       ${cn[postgres]} == postgres && ${dns[postgres]} == postgres ]] || die 'incompatible legacy postgres recipe'
    for name in "${!sources[@]}"; do
        [[ ${purposes[$name]} == RUNTIME ]] || die 'legacy postgres custody did not issue bootstrap outputs'
    done
    safe_dir "$base/postgres"; regular "$base/postgres/complete" 0:0 400
    cmp -s -- "$base/postgres/complete" <(printf 'issued\n') || die 'invalid legacy postgres completion record'
    legacy=yes
else
    [[ $initialized == no ]] || die 'missing original site PKI custody'
    for name in "${!sources[@]}"; do
        if present "$inputs/$name"; then die "refusing to replace or adopt existing $name"; fi
    done
    publish "$claim" 0:0 400 <<< "$receipt"
    sync -f "$inputs"
    mkdir -m 0700 -- "$base"
    for id in "${!dirs[@]}"; do mkdir -m 0700 -- "$base/$id"; done
    fresh=yes
fi

new_key() { openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$1"; }
eku() {
    case $1 in
        server) printf serverAuth ;;
        client) printf clientAuth ;;
        node) printf serverAuth,clientAuth ;;
    esac
}
ca_constraints='basicConstraints=critical,CA:TRUE,pathlen:0'
ca_usage='keyUsage=critical,keyCertSign,cRLSign'
leaf_constraints='basicConstraints=critical,CA:FALSE'
leaf_usage='keyUsage=critical,digitalSignature,keyEncipherment'
if [[ $fresh == yes ]]; then
    for auth in "${!authorities[@]}"; do
        dir=$base/$auth
        new_key "$dir/ca-key.pem"
        openssl req -config /dev/null -x509 -new -key "$dir/ca-key.pem" -sha256 -days 3650 \
            -subj "/CN=p0-private-$auth-ca" -addext "$ca_constraints" -addext "$ca_usage" \
            -addext 'subjectKeyIdentifier=hash' -out "$dir/ca.pem"
    done
    for id in "${!usage[@]}"; do
        dir=$base/$id; auth=${authority[$id]}; kind=${usage[$id]}
        new_key "$dir/key.pem"
        [[ $kind != sign ]] || continue
        openssl req -config /dev/null -new -key "$dir/key.pem" -sha256 -subj "/CN=${cn[$id]}" -out "$dir/request"
        {
            printf '%s\n' "$leaf_constraints" "$leaf_usage" "extendedKeyUsage=$(eku "$kind")" \
                'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid:always'
            if [[ ${dns[$id]} != - ]]; then printf 'subjectAltName=DNS:%s\n' "${dns[$id]//,/,DNS:}"; fi
        } | openssl x509 -req -in "$dir/request" -CA "$base/$auth/ca.pem" -CAkey "$base/$auth/ca-key.pem" \
            -set_serial "0x$(openssl rand -hex 16)" -days 365 -sha256 -extfile /dev/stdin -out "$dir/cert.pem"
        rm -- "$dir/request"
    done
    for path in "${!custody[@]}"; do chmod 0400 -- "$base/$path"; done
fi

for auth in "${!authorities[@]}"; do
    present "$base/$auth" || die "missing existing authority: $auth; refusing to replace or adopt PKI custody"
done
for id in "${!dirs[@]}"; do safe_dir "$base/$id"; done
for path in "${!custody[@]}"; do regular "$base/$path" 0:0 400; done
custody_hashes() { printf '%s\n' "${!custody[@]}" | sort | (cd -- "$base"; xargs -r sha256sum --); }
if [[ $fresh == no && $legacy == no ]]; then
    hashes=$(custody_hashes)
    cmp -s -- "$complete" <(printf '%s\n' "$hashes") || die 'PKI custody differs from original issuance'
fi

check_key() {
    local header pub
    IFS= read -r header < "$1"
    [[ $header == '-----BEGIN PRIVATE KEY-----' ]] || die "not an unencrypted PKCS#8 key: $1"
    [[ $(openssl rsa -in "$1" -passin pass: -check -noout) == 'RSA key ok' ]] || die "invalid RSA key: $1"
    openssl pkey -in "$1" -passin pass: -outform PEM | cmp -s -- "$1" - || die "not a single PKCS#8 PEM key: $1"
    pub=$(openssl pkey -in "$1" -passin pass: -pubout | openssl pkey -pubin -text -noout)
    [[ ${pub%%$'\n'*} == 'Public-Key: (3072 bit)' ]] || die "not an RSA3072 key: $1"
}
check_cert() {
    local cert=$1 key=$2 subject=$3 key_hash cert_hash
    openssl x509 -in "$cert" -outform PEM | cmp -s -- "$cert" - || die "not a single PEM certificate: $cert"
    key_hash=$(openssl pkey -in "$key" -passin pass: -pubout | sha256sum)
    cert_hash=$(openssl x509 -in "$cert" -pubkey -noout | sha256sum)
    [[ $key_hash == "$cert_hash" ]] || die "key does not match certificate: $cert"
    [[ $(openssl x509 -in "$cert" -subject -nameopt RFC2253 -noout) == "subject=CN=$subject" ]] || die "CN mismatch: $cert"
}
check_ext() {
    local actual
    actual=$(openssl x509 -in "$1" -noout -ext "$2" 2>/dev/null) || die "cannot read $2: $1"
    [[ $actual == "$3" ]] || die "$2 mismatch: $1"
}
for auth in "${!authorities[@]}"; do
    dir=$base/$auth; ca=$dir/ca.pem
    check_key "$dir/ca-key.pem"; check_cert "$ca" "$dir/ca-key.pem" "p0-private-$auth-ca"
    [[ $(openssl x509 -in "$ca" -issuer -nameopt RFC2253 -noout) == "issuer=CN=p0-private-$auth-ca" ]] || die "issuer is not self-issued: $ca"
    check_ext "$ca" basicConstraints $'X509v3 Basic Constraints: critical\n    CA:TRUE, pathlen:0'
    check_ext "$ca" keyUsage $'X509v3 Key Usage: critical\n    Certificate Sign, CRL Sign'
    openssl verify -x509_strict -check_ss_sig -trusted "$ca" "$ca" >/dev/null
done
for id in "${!usage[@]}"; do
    dir=$base/$id; kind=${usage[$id]}
    check_key "$dir/key.pem"
    [[ $kind != sign ]] || continue
    cert=$dir/cert.pem; ca=$base/${authority[$id]}/ca.pem
    check_cert "$cert" "$dir/key.pem" "${cn[$id]}"
    check_ext "$cert" basicConstraints $'X509v3 Basic Constraints: critical\n    CA:FALSE'
    check_ext "$cert" keyUsage $'X509v3 Key Usage: critical\n    Digital Signature, Key Encipherment'
    sans=
    if [[ ${dns[$id]} != - ]]; then sans=$'X509v3 Subject Alternative Name: \n    DNS:'${dns[$id]//,/, DNS:}; fi
    check_ext "$cert" subjectAltName "$sans"
    if [[ -n $sans ]]; then
        # Also check each name through OpenSSL's matcher: display text alone
        # must not let a single malformed SAN masquerade as a list of names.
        IFS=, read -ra list <<< "${dns[$id]}"
        for name in "${list[@]}"; do
            openssl verify -x509_strict -trusted "$ca" -verify_hostname "$name" "$cert" >/dev/null
        done
    fi
    case $kind in
        server) expected_eku='TLS Web Server Authentication' ;;
        client) expected_eku='TLS Web Client Authentication' ;;
        node) expected_eku='TLS Web Server Authentication, TLS Web Client Authentication' ;;
    esac
    check_ext "$cert" extendedKeyUsage $'X509v3 Extended Key Usage: \n    '"$expected_eku"
    if [[ $kind != client ]]; then openssl verify -x509_strict -trusted "$ca" -purpose sslserver "$cert" >/dev/null; fi
    if [[ $kind != server ]]; then openssl verify -x509_strict -trusted "$ca" -purpose sslclient "$cert" >/dev/null; fi
done


output_bytes() {
    local item id kind
    local -a list
    IFS=, read -ra list <<< "${sources[$1]}"
    for item in "${list[@]}"; do
        id=${item#*:}; kind=${item%%:*}
        tee < "$base/$id/$kind.pem"
    done
}
for name in "${!sources[@]}"; do
    path=$inputs/$name; owner=${owners[$name]}; mode=444
    if [[ ${sources[$name]} == key:* || $owner != 0:0 ]]; then mode=400; fi
    if [[ $fresh == yes ]]; then
        output_bytes "$name" | publish "$path" "$owner" "$mode"
    elif [[ ${purposes[$name]} == BOOTSTRAP ]] && ! present "$path"; then
        "$(dirname -- "$0")/retired-bootstrap" "$site" "$bundle" "$name" "${bootstrap[$name]}"
        continue
    fi
    regular "$path" "$owner" "$mode"
    # Capture the digest on each side so generator failures cannot be lost in
    # a process substitution, and the comparison covers the full ordered bundle.
    expected=$(output_bytes "$name" | sha256sum)
    actual=$(sha256sum < "$path")
    [[ $actual == "$expected" ]] || die "site input differs from original issuance: $name"
done
if [[ $fresh == yes ]]; then
    hashes=$(custody_hashes)
    sync -f "$site"
    publish "$complete" 0:0 400 <<< "$hashes"
    sync -f "$base"
fi

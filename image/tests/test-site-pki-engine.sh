#!/bin/bash
# Exercise the guest engine with disposable site directories; no release build or services.
set -euo pipefail
if (( EUID != 0 )); then exec fakeroot -- bash "$0" "$@"; fi
umask 077
export LC_ALL=C
helper=$(dirname -- "$0")/../guest/site-pki.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
site=$work/site; bundle=$work/bundle; inputs=$site/inputs; pki=$site/pki
mkdir -- "$site" "$inputs" "$bundle"
issue() { bash "$helper" "$site" "$bundle" "$1"; }
refuse() {
    if issue "$1" > "$work/log" 2>&1; then echo "unexpected success (wanted: $2)" >&2; exit 1; fi
    if ! grep -qF -- "$2" "$work/log"; then tee < "$work/log" >&2; exit 1; fi
}
mode() { [[ $(stat -c '%u:%g:%a' -- "$1") == "$2" ]]; }
absent() { [[ ! -e $1 && ! -L $1 ]]; }

issue yes                       # no manifest and no inputs
: > "$bundle/site-pki.tsv"
: > "$bundle/inputs.tsv"
issue no                        # empty selection
absent "$pki"
printf 'lost.pem\tmail\tRUNTIME\tmail\tsite-pki\n' > "$bundle/inputs.tsv"
refuse no 'unbound or mismatched PKI input'
: > "$bundle/inputs.tsv"
rm "$bundle/site-pki.tsv"
ln -s nowhere "$bundle/site-pki.tsv"
refuse no 'invalid manifest'
rm "$bundle/site-pki.tsv"

{
    printf 'output\ttrust.pem\tca:mail,ca:nodes\t0:0\tRUNTIME\n'
    printf 'identity\tmail\tmail\tmail\tserver\tmail,smtp.example.test\n'
    printf 'identity\tworker\tnodes\tworker\tnode\tworker,worker.example.test\n'
    printf 'identity\tagent\tnodes\tagent\tclient\t-\n'
    printf 'identity\tmessage-signing\t-\t-\tsign\t-\n'
    printf 'output\tworker.pem\tcert:worker\t123:124\tRUNTIME\n'
    printf 'output\tworker-key.pem\tkey:worker\t123:124\tRUNTIME\n'
    printf 'output\tagent-key.pem\tkey:agent\t345:346\tBOOTSTRAP\n'
    printf 'output\tsigning-key.pem\tkey:message-signing\t234:234\tRUNTIME\n'
} > "$bundle/site-pki.tsv"
{
    printf 'trust.pem\tmail\tRUNTIME\tworker\tsite-pki\n'
    printf 'worker.pem\tnodes\tRUNTIME\tworker\tsite-pki\n'
    printf 'worker-key.pem\tnodes\tRUNTIME\tworker\tsite-pki\n'
    printf 'agent-key.pem\tnodes\tBOOTSTRAP\tfirst,second\tsite-pki\n'
    printf 'signing-key.pem\tmail\tRUNTIME\tmail\tsite-pki\n'
    printf 'unrelated.conf\tmail\tRUNTIME\tmail\trelease\n'
} > "$bundle/inputs.tsv"
cp "$bundle/site-pki.tsv" "$work/recipe"
cp "$bundle/inputs.tsv" "$work/bindings"
invalid_row() {
    { tee < "$work/recipe"; printf '%s\n' "$1"; } > "$bundle/site-pki.tsv"
    refuse no "$2"
    absent "$pki"
}
invalid_row $'identity\tbad/dir\tmail\tbad\tserver\tbad' 'invalid PKI recipe row'
invalid_row $'identity\tbad\tmail\tbad/OU=extra\tserver\tbad' 'invalid PKI recipe row'
invalid_row $'identity\tbad\tmail\tbad\tserver\tbad,extra;section' 'invalid PKI recipe row'
invalid_row $'identity\tbad\tmail\tbad\tnode\tbad,Bad' 'duplicate DNS SAN'
invalid_row $'identity\tmail\tmail\tmail\tserver\tmail' 'duplicate identity'
invalid_row $'identity\tbad\tmail\tbad\tsign\t-' 'signing key cannot have'
invalid_row $'output\tbad.pem\tca:missing\t0:0\tRUNTIME' 'unknown authority reference'
invalid_row $'output\tbad.pem\tcert:message-signing\t0:0\tRUNTIME' 'unknown certificate reference'
invalid_row $'output\tbad.pem\tca:mail,key:worker\t0:0\tRUNTIME' 'key in bundle'
invalid_row $'output\tbad.pem\tkey:worker\t4294967295:0\tRUNTIME' 'invalid numeric owner'
invalid_row $'output\tbad.pem\tca:mail\t0:0\tRUNTIME' 'undeclared PKI output'
invalid_row $'output\ttrust.pem\tca:mail\t0:0\tRUNTIME' 'duplicate output'
cp "$work/recipe" "$bundle/site-pki.tsv"
printf 'agent-key.pem\tnodes\tRUNTIME\tfirst\tsite-pki\n' > "$bundle/inputs.tsv"
refuse no 'unbound or mismatched PKI input'
cp "$work/bindings" "$bundle/inputs.tsv"
refuse yes 'missing original site PKI custody'
ln -s nowhere "$inputs/trust.pem"
refuse no 'refusing to replace or adopt existing'
[[ -L $inputs/trust.pem ]]; absent "$pki"
rm "$inputs/trust.pem"
printf 'existing\n' > "$inputs/trust.pem"
refuse no 'refusing to replace or adopt existing'
grep -Fxq existing "$inputs/trust.pem"; absent "$pki"
rm "$inputs/trust.pem"
ln -s "$inputs" "$pki"
refuse no 'invalid private directory'
rm "$pki"

issue no & first=$!
issue no & second=$!
wait "$first"; wait "$second"
# Ordered, byte-for-byte, cross-authority trust; there is no exported CA key.
{ tee < "$pki/mail/ca.pem"; tee < "$pki/nodes/ca.pem"; } | cmp - "$inputs/trust.pem"
mode "$inputs/trust.pem" 0:0:444
mode "$inputs/worker.pem" 123:124:400   # explicitly owner-private export (e.g. the RSS CA reader)
mode "$inputs/worker-key.pem" 123:124:400
mode "$inputs/signing-key.pem" 234:234:400
mode "$inputs/agent-key.pem" 345:346:400
cmp "$pki/message-signing/key.pem" "$inputs/signing-key.pem"
absent "$pki/message-signing/cert.pem"
absent "$inputs/ca-key.pem"
absent "$inputs/mail.pem"
absent "$inputs/mail-key.pem"
mode "$pki/mail" 0:0:700
for file in ca-key.pem key.pem ca.pem cert.pem; do mode "$pki/mail/$file" 0:0:400; done
for host in mail smtp.example.test; do
    openssl verify -x509_strict -trusted "$inputs/trust.pem" -purpose sslserver -verify_hostname "$host" "$pki/mail/cert.pem" >/dev/null
done
for purpose in sslserver sslclient; do
    openssl verify -x509_strict -trusted "$inputs/trust.pem" -purpose "$purpose" -verify_hostname worker.example.test "$inputs/worker.pem" >/dev/null
done
openssl verify -x509_strict -trusted "$inputs/trust.pem" -purpose sslclient "$pki/agent/cert.pem" >/dev/null
if openssl verify -trusted "$pki/mail/ca.pem" "$pki/worker/cert.pem" >/dev/null 2>&1; then exit 1; fi
if openssl verify -trusted "$inputs/trust.pem" -purpose sslserver "$pki/agent/cert.pem" >/dev/null 2>&1; then exit 1; fi
IFS= read -r header < "$inputs/signing-key.pem"
[[ $header == '-----BEGIN PRIVATE KEY-----' ]]
openssl pkey -in "$inputs/signing-key.pem" -check -noout >/dev/null

cp -a "$site" "$work/original"
sort -r "$work/recipe" > "$bundle/site-pki.tsv"
issue no; issue yes
diff -qr "$work/original" "$site"
awk 'BEGIN { FS=OFS="\t" } $1=="identity" && $2=="mail" {$6=$6 ",extra.example.test"} {print}' "$work/recipe" > "$bundle/site-pki.tsv"
refuse no 'PKI recipe differs from original site'
cp "$work/recipe" "$bundle/site-pki.tsv"
mv "$pki" "$work/hidden-pki"
refuse no 'invalid private directory'
mv "$work/hidden-pki" "$pki"
mv "$pki/.complete" "$work/complete"
refuse no 'missing or unsafe file'
mv "$work/complete" "$pki/.complete"
mv "$pki/mail/key.pem" "$work/mail-key"
refuse no 'missing or unsafe file'
ln -s "$work/mail-key" "$pki/mail/key.pem"
refuse yes 'missing or unsafe file'
rm "$pki/mail/key.pem"
mv "$work/mail-key" "$pki/mail/key.pem"
chmod 0600 "$pki/mail/cert.pem"
printf '\n' >> "$pki/mail/cert.pem"
chmod 0400 "$pki/mail/cert.pem"
refuse yes 'PKI custody differs from original issuance'
cp -p "$work/original/pki/mail/cert.pem" "$pki/mail/cert.pem"
chmod 0444 "$inputs/worker-key.pem"
refuse yes 'missing or unsafe file'
chmod 0400 "$inputs/worker-key.pem"
mv "$inputs/trust.pem" "$work/trust"
refuse no 'missing or unsafe file'
absent "$inputs/trust.pem"
{ tee < "$pki/nodes/ca.pem"; tee < "$pki/mail/ca.pem"; } > "$inputs/trust.pem"
chmod 0444 "$inputs/trust.pem"
refuse yes 'site input differs from original issuance'
mv -f "$work/trust" "$inputs/trust.pem"

# Receipt fixtures match the on-disk format of guest/initializer.sh.
rm "$inputs/agent-key.pem"
refuse no 'invalid private directory'
mkdir "$site/initializers"
state=$site/initializers
printf -v one '%064d' 1; printf -v two '%064d' 2
printf 'p0v3-vm-first\t%s\np0v3-vm-second\t%s\n' "$one" "$two" > "$bundle/initializers.tsv"
install -m 0400 "$bundle/initializers.tsv" "$state/plan.tsv"
for pair in "first:$one" "second:$two"; do
    printf '%s\n' "${pair#*:}" > "$state/p0v3-vm-${pair%:*}.started"
done
printf '%s\n' "$one" > "$state/p0v3-vm-first.completed"
refuse yes 'p0v3-vm-second.completed'
printf '%s\n' "$one" > "$state/p0v3-vm-second.completed"
refuse yes 'invalid initializer receipt'
printf '%s\n' "$two" > "$state/p0v3-vm-second.completed"
printf '\n' >> "$bundle/initializers.tsv"
refuse yes 'initializer plan differs from original site'
cp "$state/plan.tsv" "$bundle/initializers.tsv"
issue no; issue yes
absent "$inputs/agent-key.pem"
ln -s nowhere "$inputs/agent-key.pem"
refuse yes 'missing or unsafe file' # dangling symlink is not retirement

# 3fc9bdf custody fixture: layout, extensions, file modes and marker as issued
# by the original helper, then verify using only the replacement TSV format.
site=$work/legacy; inputs=$site/inputs; pki=$site/pki; pg=$pki/postgres
mkdir -p "$inputs" "$pg"
openssl req -x509 -newkey rsa:3072 -noenc -sha256 -days 3650 -subj '/CN=p0-private-postgres-ca' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$pg/ca-key.pem" -out "$pg/ca.pem" 2> "$work/openssl.log"
openssl req -new -newkey rsa:3072 -noenc -sha256 -subj '/CN=postgres' -keyout "$pg/key.pem" \
    -out "$work/pg.csr" 2> "$work/openssl.log"
legacy_leaf() {
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' \
        'extendedKeyUsage=serverAuth' "subjectAltName=$1" > "$work/ext"
    openssl x509 -req -in "$work/pg.csr" -CA "$pg/ca.pem" -CAkey "$pg/ca-key.pem" -set_serial "$2" \
        -days 365 -sha256 -extfile "$work/ext" -out "$pg/cert.pem"
    chmod 0400 "$pg/cert.pem"
    install -m 0444 "$pg/cert.pem" "$inputs/postgres.pem"
}
legacy_leaf DNS:postgres 42
printf 'issued\n' > "$pg/complete"
chmod 0400 "$pg/"*.pem "$pg/complete"
install -m 0400 -o 999 -g 999 "$pg/key.pem" "$inputs/postgres-key.pem"
install -m 0444 "$pg/ca.pem" "$inputs/postgres-ca.pem"
install -m 0444 "$pg/ca.pem" "$inputs/firefly-db-ca.pem"
{
    printf 'identity\tpostgres\tpostgres\tpostgres\tserver\tpostgres\n'
    printf 'output\tpostgres.pem\tcert:postgres\t0:0\tRUNTIME\n'
    printf 'output\tpostgres-key.pem\tkey:postgres\t999:999\tRUNTIME\n'
    printf 'output\tpostgres-ca.pem\tca:postgres\t0:0\tRUNTIME\n'
    printf 'output\tfirefly-db-ca.pem\tca:postgres\t0:0\tRUNTIME\n'
} > "$bundle/site-pki.tsv"
{
    printf 'postgres.pem\tpostgres\tRUNTIME\tpostgres\tsite-pki\n'
    printf 'postgres-key.pem\tpostgres\tRUNTIME\tpostgres\tsite-pki\n'
    printf 'postgres-ca.pem\tpostgres\tRUNTIME\tkeycloak\tsite-pki\n'
    printf 'firefly-db-ca.pem\tfirefly-iii\tRUNTIME\tfirefly-iii\tsite-pki\n'
} > "$bundle/inputs.tsv"
cp -a "$site" "$work/legacy-original"
issue yes; issue no
diff -qr "$work/legacy-original" "$site"
mode "$inputs/postgres-key.pem" 999:999:400
mv "$pg/complete" "$work/pg-complete"
refuse no 'missing or unsafe file'
mv "$work/pg-complete" "$pg/complete"
legacy_leaf DNS:postgres,DNS:extra.example.test 43
refuse yes 'subjectAltName mismatch'
awk 'BEGIN { FS=OFS="\t" } $1=="identity" {$6=$6 ",extra.example.test"} {print}' "$bundle/site-pki.tsv" > "$work/new-plan"
mv "$work/new-plan" "$bundle/site-pki.tsv"
refuse yes 'incompatible legacy postgres recipe'

echo 'PASS: site PKI engine, ordered trust, custody and output checks, bootstrap retirement, and legacy PostgreSQL upgrade'

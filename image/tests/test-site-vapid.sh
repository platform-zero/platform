#!/bin/bash
# Isolated OpenSSL VAPID fixtures only. Never print a private scalar.
set +ax
set -eEuo pipefail
trap 'printf "site-vapid test failed at line %s\n" "$LINENO" >&2' ERR
umask 077
export LC_ALL=C
if (( EUID != 0 )); then exec fakeroot -- bash "$0" "$@"; fi
helper=$(realpath -- "$(dirname -- "$0")/../guest/site-vapid.sh")
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
site=$work/site other=$work/other
mkdir -- "$site" "$other"
vapid() { bash "$helper" "$@"; }
refused() {
    if vapid "$@" > "$work/refused.out" 2> "$work/refused.err"; then
        printf 'unexpected VAPID helper success\n' >&2; exit 1
    fi
    [[ ! -s $work/refused.out && -s $work/refused.err ]]
}
empty_init() {
    vapid "$1" init "$2" > "$work/init.out" 2> "$work/init.err"
    [[ ! -s $work/init.out && ! -s $work/init.err ]]
}
refused "$site" init yes
refused "$site" public
refused "$site" private
[[ ! -e $site/site-vapid ]]
empty_init "$site" no
empty_init "$other" no
custody=$site/site-vapid key=$site/site-vapid/key.pem receipt=$site/site-vapid/key.sha256
[[ $(stat -c '%u:%g:%a' -- "$custody") == 0:0:700 ]]
[[ $(stat -c '%u:%g:%a:%h' -- "$key") == 0:0:400:1 ]]
[[ $(stat -c '%u:%g:%a:%h' -- "$receipt") == 0:0:400:1 ]]
# Even if the caller invokes bash with xtrace, the helper must not log key material.
bash -x "$helper" "$site" private > "$work/private" 2> "$work/private.err"
printf '+ set +ax\n' | cmp -s -- "$work/private.err" -
vapid "$site" public > "$work/public"
[[ $(wc -c < "$work/private") == 43 && $(wc -c < "$work/public") == 87 ]]
grep -Eq '^[A-Za-z0-9_-]{43}$' "$work/private"
grep -Eq '^[A-Za-z0-9_-]{87}$' "$work/public"
decode() { { tr '_-' '/+' < "$1"; printf '='; } | openssl base64 -d -A; }
decode "$work/private" > "$work/scalar"
decode "$work/public" > "$work/point"
[[ $(wc -c < "$work/scalar") == 32 && $(wc -c < "$work/point") == 65 ]]
[[ $(od -An -N1 -tu1 -- "$work/point" | tr -d '[:space:]') == 4 ]]
# Build SEC1 from only the decoded scalar and curve parameters (no public key),
# and compare OpenSSL's derived point to what the guest would render.
{
    printf '\x30\x31\x02\x01\x01\x04\x20'
    dd if="$work/scalar" status=none
    printf '\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07'
} | openssl ec -inform DER -pubout -outform DER -conv_form uncompressed 2>/dev/null |
    tail -c 65 | cmp -s -- "$work/point" -

snapshot=$(stat -c '%i:%s:%Y' -- "$key" "$receipt")
empty_init "$site" no
empty_init "$site" yes
[[ $(stat -c '%i:%s:%Y' -- "$key" "$receipt") == "$snapshot" ]]
vapid "$site" private | cmp -s -- "$work/private" -
vapid "$site" public | cmp -s -- "$work/public" -
vapid "$other" public > "$work/other-public"
if cmp -s -- "$work/public" "$work/other-public"; then
    printf 'independent sites share a VAPID key\n' >&2; exit 1
fi

# Existing custody is never repaired, even if first boot is retried.
mv -- "$key" "$work/key.saved"
refused "$site" init yes
refused "$site" init no
refused "$site" public
refused "$site" private
[[ ! -e $key ]]
ln -s -- "$work/key.saved" "$key"
refused "$site" init no
rm -- "$key"
cp -p -- "$other/site-vapid/key.pem" "$key"
refused "$site" init yes
refused "$site" private
mv -f -- "$work/key.saved" "$key"
mv -- "$receipt" "$work/receipt.saved"
refused "$site" init no
[[ ! -e $receipt ]]
mv -- "$work/receipt.saved" "$receipt"
empty_init "$site" yes

mkdir -m 0700 -- "$work/partial" "$work/partial/site-vapid" "$work/alias"
ln -s -- "$custody" "$work/alias/site-vapid"
refused "$work/partial" init no
refused "$work/alias" init no
refused "$work/alias" private

# A matching receipt alone cannot bless an unrelated EC curve.
wrong=$other/site-vapid
rm -- "$wrong/key.pem" "$wrong/key.sha256"
(umask 377; openssl ecparam -name secp384r1 -genkey -noout > "$wrong/key.pem")
(umask 377; sha256sum < "$wrong/key.pem" > "$wrong/key.sha256")
refused "$other" init yes
refused "$other" private
printf 'site-vapid fixtures passed: P-256 pair, reuse, changed/lost/unsafe custody refusal\n'

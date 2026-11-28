#!/bin/bash
# Isolated renderer unit test only: no canonical enrollment or existing site.
set -eEuo pipefail
trap 'printf "site-render test failed at line %s\n" "$LINENO" >&2' ERR
umask 077
export LC_ALL=C
if (( EUID != 0 )); then exec fakeroot -- bash "$0" "$@"; fi
helper=$(realpath -- "$(dirname -- "$0")/../guest/site-render.sh")
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
bundle=$work/bundle; templates=$bundle/site-templates
mkdir -p -- "$templates"
printf '%s\n' $'app.env\t123:456\t0440\tRUNTIME' $'health.env\t0:0\t0400\tRUNTIME' \
    $'mail-seed.json\t0:0\t0400\tBOOTSTRAP' $'program.sh\t0:0\t0400\tRUNTIME' \
    $'empty.conf\t0:0\t0400\tRUNTIME' > "$bundle/site-render.tsv"
printf '%s\n' $'app.env\ttest\tRUNTIME\tapp\tsite-render' $'health.env\ttest\tRUNTIME\thealth\tsite-render' \
    $'mail-seed.json\ttest\tBOOTSTRAP\tinit\tsite-render' $'program.sh\ttest\tRUNTIME\tapp\tsite-render' \
    $'empty.conf\ttest\tRUNTIME\tapp\tsite-render' $'other.conf\ttest\tRUNTIME\tapp\trelease' > "$bundle/inputs.tsv"
printf '\n%s\n\n\n' 'A={{p0:hex:shared}}|{{p0:b64:shared}}|{{p0:b64url:shared}}|{{p0:uuid:shared}}' > "$templates/app.env"
printf '%s' '{{p0:hex:shared}}:{{p0:hex:health}}' > "$templates/health.env"
printf '%s\n\n' '{"cert":"{{p0:json-pem:mail-cert}}","key":"{{p0:json-pem:mail-key}}","boot":"{{p0:hex:bootstrap-only}}"}' > "$templates/mail-seed.json"
# Literal shell syntax is intentional; the renderer must not evaluate it.
# shellcheck disable=SC2016
printf '%s\n\000\377\n\n' '#!/bin/bash' 'echo "{{ .Field }} $(echo never evaluated) p0:literal %s"' > "$templates/program.sh"
: > "$templates/empty.conf"

site=$work/site; other=$work/other
make_site() {
    mkdir -p -- "$1/inputs" "$1/pki/mail"
    printf '%s\n%s\n%s\n\n' '-----BEGIN CERTIFICATE-----' $'test-"-\\' '-----END CERTIFICATE-----' > "$1/pki/mail/cert.pem"
    printf '%s\r\n\t\001\000\n' 'test-key' > "$1/pki/mail/key.pem"
    chmod 0400 -- "$1"/pki/mail/*.pem
}
issue() { bash "$helper" "$1" "${3:-$bundle}" "$2"; }
refused() {
    local s=$1 lifecycle=$2 reason=$3
    if issue "$s" "$lifecycle" "${4:-$bundle}" > "$work/refused" 2>&1; then
        printf 'unexpected success (%s)\n' "$reason" >&2; exit 1
    fi
    grep -qF -- "$reason" "$work/refused" || { printf 'wrong refusal (expected %s)\n' "$reason" >&2; exit 1; }
}
make_site "$site"; make_site "$other"
refused "$site" yes 'missing original render custody'
# Two first-boot callers on one site must cooperate, not publish twice.
issue "$site" no & first=$!
issue "$site" no & second=$!
wait "$first"; wait "$second"
issue "$other" no
f=$site/inputs; c=$site/site-render
[[ $(stat -c '%u:%g:%a:%h' -- "$f/app.env") == 123:456:440:1 ]]
[[ $(stat -c '%u:%g:%a:%h' -- "$f/mail-seed.json") == 0:0:400:1 ]]
[[ $(stat -c '%u:%g:%a:%h:%s' -- "$c/slots/shared") == 0:0:400:1:32 ]]
[[ $(stat -c '%u:%g:%a' -- "$c/slots") == 0:0:700 ]]
hex() { od -An -v -tx1 -- "$1" | tr -d '[:space:]'; }
a=$(hex "$c/slots/shared"); h=$(hex "$c/slots/health"); boot=$(hex "$c/slots/bootstrap-only")
[[ $a != "$h" && $a != "$boot" && $h != "$boot" ]]
if cmp -s -- "$c/slots/shared" "$other/site-render/slots/shared" || cmp -s -- "$f/app.env" "$other/inputs/app.env"; then
    printf 'independent sites share slot data\n' >&2; exit 1
fi
# Check both base64 alphabets by round-trip, and the UUID bit layout/derivation.
{ IFS= read -r blank; IFS='|' read -r field std url uuid; } < "$f/app.env"
[[ -z $blank && $field == "A=$a" && $std =~ ^[A-Za-z0-9+/]{43}$ && $url =~ ^[A-Za-z0-9_-]{43}$ ]]
printf '%s=' "$std" | openssl base64 -d -A | cmp -s -- "$c/slots/shared" -
printf '%s=' "$url" | tr '_-' '/+' | openssl base64 -d -A | cmp -s -- "$c/slots/shared" -
[[ $uuid =~ ^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$ ]]
[[ $uuid == "${a:0:8}-${a:8:4}-4${a:13:3}-"?"${a:17:3}-${a:20:12}" ]]
[[ $((16#${uuid:19:1} & 3)) == $((16#${a:16:1} & 3)) ]]
printf '\nA=%s|%s|%s|%s\n\n\n' "$a" "$std" "$url" "$uuid" | cmp -s -- "$f/app.env" -
printf '%s:%s' "$a" "$h" | cmp -s -- "$f/health.env" -
printf '%s\n\n' '{"cert":"-----BEGIN CERTIFICATE-----\u000atest-\"-\\\u000a-----END CERTIFICATE-----\u000a\u000a","key":"test-key\u000d\u000a\u0009\u0001\u0000\u000a","boot":"'"$boot"'"}' |
    cmp -s -- "$f/mail-seed.json" -
cmp -s -- "$templates/program.sh" "$f/program.sh"
cmp -s -- "$templates/empty.conf" "$f/empty.conf"

cp -a -- "$site" "$work/restore"; restored=$work/restore
issue "$site" no; issue "$site" yes; issue "$restored" yes
diff -qr -- "$site" "$restored" >/dev/null
rm -- "$f/mail-seed.json"
refused "$site" no 'missing or unsafe input mail-seed.json'
refused "$site" yes 'without complete original initializer receipts'
mkdir -m 0700 "$site/initializers"; printf -v job '%064d' 1
printf 'p0v3-vm-init\t%s\n' "$job" > "$bundle/initializers.tsv"
install -m 0400 "$bundle/initializers.tsv" "$site/initializers/plan.tsv"
for suffix in started completed; do printf '%s\n' "$job" > "$site/initializers/p0v3-vm-init.$suffix"; done
issue "$site" yes; [[ ! -e $f/mail-seed.json ]]
# Retired input absence is not permission to lose or rebind its slot.
rm -- "$c/slots/bootstrap-only"
refused "$site" yes 'missing or unsafe slot bootstrap-only'
[[ ! -e $c/slots/bootstrap-only ]]
cp -p -- "$other/site-render/slots/bootstrap-only" "$c/slots/bootstrap-only"
refused "$site" yes 'custody differs from original'
cp -p -- "$restored/site-render/slots/bootstrap-only" "$c/slots/bootstrap-only"
chmod 0600 -- "$site/pki/mail/cert.pem"
printf '\n' >> "$site/pki/mail/cert.pem"
chmod 0400 -- "$site/pki/mail/cert.pem"
refused "$site" yes 'custody differs from original'
rm -- "$site/pki/mail/cert.pem"
cp -p -- "$restored/pki/mail/cert.pem" "$site/pki/mail/cert.pem"
ln -s -- "$restored/inputs/mail-seed.json" "$f/mail-seed.json"
refused "$site" yes 'missing or unsafe input mail-seed.json'
rm -- "$f/mail-seed.json"
cp -p -- "$other/inputs/mail-seed.json" "$f/mail-seed.json"
refused "$site" yes 'differs from expected bytes'
rm -- "$f/mail-seed.json" "$f/health.env"
refused "$site" yes 'missing or unsafe input health.env'
[[ ! -e $f/health.env ]]
ln -- "$restored/inputs/health.env" "$f/health.env"
refused "$site" yes 'missing or unsafe input health.env'
rm -- "$f/health.env"
cp -p -- "$restored/inputs/health.env" "$f/health.env"
issue "$site" yes
rm -- "$c/complete"
refused "$site" no 'missing or unsafe render completion receipt'
rm -rf -- "$c"
refused "$site" no 'refusing to replace or adopt existing input'
refused "$site" yes 'missing original render custody'

bad=$work/bad; clean=$work/clean; make_site "$clean"
cp -a -- "$bundle" "$bad"
for token in '{{p0:hex:slot' '{{p0:unknown:slot}}' '{{p0:b64:../slot}}' '{{ p0:hex:slot}}' '{{p0:hex:}}'; do
    printf '%s\n' "$token" > "$bad/site-templates/app.env"
    refused "$clean" no 'malformed render marker' "$bad"
    [[ ! -e $clean/site-render ]]
done
printf '%s' '{{p0:json-pem:mail-key}}' > "$bad/site-templates/app.env"
refused "$clean" no 'forbidden PEM marker' "$bad"
cp -- "$templates/app.env" "$bad/site-templates/app.env"
printf '\n' >> "$bad/site-templates/app.env"
refused "$restored" yes 'recipe or custody differs from original' "$bad"
cp -- "$templates/app.env" "$bad/site-templates/app.env"
printf '%s' '{{p0:json-pem:postgres-key}}' > "$bad/site-templates/mail-seed.json"
refused "$clean" no 'forbidden PEM marker' "$bad"
cp -- "$templates/mail-seed.json" "$bad/site-templates/mail-seed.json"
rm -- "$clean/pki/mail/key.pem"
ln -s -- "$site/pki/mail/key.pem" "$clean/pki/mail/key.pem"
refused "$clean" no 'missing or unsafe mail-key custody' "$bad"
rm -- "$bad/site-templates/app.env"
ln -s -- "$templates/app.env" "$bad/site-templates/app.env"
refused "$clean" no 'missing or unsafe template' "$bad"
printf '%s\n' $'health.env\ttest\tRUNTIME\thealth\tsite-render' >> "$bad/inputs.tsv"
refused "$clean" no 'duplicate input binding' "$bad"
printf '%s\n' $'app.env\ttest\tBOOTSTRAP\tapp\tsite-render' > "$bad/inputs.tsv"
refused "$clean" no 'purpose mismatch' "$bad"
printf '%s\n' $'absent.env\ttest\tRUNTIME\tapp\tsite-render' > "$bad/inputs.tsv"
refused "$clean" no 'unbound render input' "$bad"
printf '%s\n' $'app.env\ttest\tRUNTIME\tapp\tsite' > "$bad/inputs.tsv"
refused "$clean" no 'undeclared render input' "$bad"
printf '\000' >> "$bad/site-render.tsv"
refused "$clean" no 'NUL in manifest' "$bad"
[[ ! -e $clean/site-render ]]

# A pending site (no site-id yet) must not replace a key even if an entire VAPID directory was lost.
vs=$work/vsite; vb=$work/vbundle
mkdir -p "$vs/inputs" "$vb/site-templates"
printf '%s\n' $'mastodon.env\t0:0\t0400\tRUNTIME' > "$vb/site-render.tsv"
printf '%s\n' $'mastodon.env\tmastodon\tRUNTIME\tmastodon\tsite-render' > "$vb/inputs.tsv"
printf '%s\n' 'PRIVATE={{p0:vapid-private:mastodon}}' 'PUBLIC={{p0:vapid-public:mastodon}}' > "$vb/site-templates/mastodon.env"
issue "$vs" no "$vb"; issue "$vs" no "$vb"
grep -Eq '^PUBLIC=[A-Za-z0-9_-]{87}$' "$vs/inputs/mastodon.env"
grep -Eq '^PRIVATE=[A-Za-z0-9_-]{43}$' "$vs/inputs/mastodon.env"
mv "$vs/site-vapid" "$work/original-vapid"
refused "$vs" no 'missing original VAPID custody' "$vb"
[[ ! -e $vs/site-vapid ]]

printf '%s\n' 'PASS: independent random slots, shared encodings, exact binary/newline and PEM rendering, and locked no-clobber publication.' \
    'Complete: verify original custody and all present inputs; missing runtime or pre-initialization inputs, changed bytes and partial custody are fatal.' \
    'Retirement: only completed native consumers may lose a BOOTSTRAP output; no regeneration.'

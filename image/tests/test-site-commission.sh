#!/bin/bash
# Disposable site choices and both qBittorrent verifiers. Do not use production credentials/terms.
set -euo pipefail
if (( EUID != 0 )); then exec fakeroot -- bash "$0" "$@"; fi
umask 077
here=$(realpath "$(dirname "$0")/../guest")
w=$(mktemp -d); trap 'rm -rf -- "$w"' EXIT
# Do not inherit the operator's standing qBittorrent choice in default-denial tests.
export XDG_CONFIG_HOME=$w/operator-config
site=$w/site; b=$w/bundle; lib=$w/lib
mkdir -p "$site/inputs" "$b/site-templates" "$lib"
install -m 0755 "$here/site-commission.sh" "$lib/site-commission"
install -m 0755 "$here/site-render.sh" "$lib/site-render"
cc -std=c11 -Wall -Wextra -Werror -o "$lib/site-password" "$here/site-password.c" -lcrypt -lcrypto
cat_record() { printf '%s\n' P0-COMMISSION-V1 owner-login=labowner owner-email=labowner@p0.invalid "qbittorrent=$1" 'Local non-human test; no Internet or user agreement.'; }
cat_record accept-notice > "$w/record"
printf '%s\n' owner-login owner-email planka-terms qbt-legal > "$b/site-policy.list"
commission() { "$lib/site-commission" enroll "$site" "$b/site-policy.list"; }
refuse() { local reason=$1; shift; if "$@" > "$w/msg" 2>&1; then echo 'unexpected success' >&2; exit 1; fi; grep -Fq -- "$reason" "$w/msg" || { echo "wrong refusal; expected $reason" >&2; exit 1; }; }
refuse 'site is unclaimed' "$lib/site-commission" verify "$site"
cat_record not-accepted > "$w/not-accepted"; refuse 'site not commissioned' commission < "$w/not-accepted"
[[ ! -e $site/commission.policy && ! -e $site/inputs/.commission.sha256 ]]
sed 's/owner-login=labowner/owner-login=not.allowed/' "$w/record" > "$w/invalid"; refuse 'owner login must' commission < "$w/invalid"
printf '\000' >> "$w/invalid"; refuse 'NUL' commission < "$w/invalid"
# Missing BOTH commissioning files is not permission to claim original identities or volumes.
mkdir -p "$site/volumes/postgres" "$site/pki"
refuse 'missing or unsafe' commission < "$w/record"; rmdir "$site/pki"
for prior in ca-claims ca-history.jsonl ca-history.jsonl.pending .ca-timer-cut .ca-timer-cut.pending; do
    mkdir "$site/$prior"
    refuse 'missing or unsafe' commission < "$w/record"
    rmdir "$site/$prior"
done
printf x > "$site/volumes/postgres/prior-data"; refuse 'missing or unsafe' commission < "$w/record"
rm "$site/volumes/postgres/prior-data"; [[ ! -e $site/commission.policy && ! -e $site/inputs/.commission.sha256 ]]
commission < "$w/record"; commission < "$w/record"; "$lib/site-commission" verify "$site"
sed 's/labowner/newowner/g' "$w/record" > "$w/other"; refuse 'different owner' commission < "$w/other"
[[ $(stat -c '%a:%h' "$site/commission.policy") == 400:1 ]]
for pair in 'caddy.json caddy' 'qbittorrent-qbittorrent.conf qbittorrent' 'fixture-terms.md planka'; do
    read -r name owner <<< "$pair"
    printf '%s\t0:0\t0400\tRUNTIME\n' "$name" >> "$b/site-render.tsv"
    printf '%s\t%s\tRUNTIME\t%s\tsite-render\n' "$name" "$owner" "$owner" >> "$b/inputs.tsv"
done
printf '%s' '{{p0:policy:planka-terms}}' > "$b/site-templates/fixture-terms.md"
printf '%s\n' '{{p0:policy:owner-email}}' '{{p0:bcrypt:qbt-native}}' > "$b/site-templates/caddy.json"
printf '%s\n' '{{p0:policy:owner-login}}' '{{p0:qbt-pbkdf:qbt-native}}' '{{p0:policy:qbt-legal}}' > "$b/site-templates/qbittorrent-qbittorrent.conf"
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
cp -a "$site" "$w/restored"; "$lib/site-render" "$w/restored" "$b" yes; diff -qr "$site" "$w/restored"
tail -n +5 "$w/record" | cmp - "$site/inputs/fixture-terms.md"
python3 - "$site" <<'PY'
import base64,ctypes,hashlib,pathlib,re,sys
s=pathlib.Path(sys.argv[1]); secret=(s/'site-render/slots/qbt-native').read_bytes().hex().encode(); f=s/'inputs'
login,native,legal=(f/'qbittorrent-qbittorrent.conf').read_text().splitlines()
assert login=='labowner' and legal=='true'
salt,digest=map(base64.b64decode,re.fullmatch(r'@ByteArray\(([^:]+):([^)]+)\)',native).groups())
assert len(salt)==16 and hashlib.pbkdf2_hmac('sha512',secret,salt,100000)==digest
email,edge=(f/'caddy.json').read_bytes().splitlines(); crypt=ctypes.CDLL('libcrypt.so.1').crypt
crypt.argtypes=[ctypes.c_char_p,ctypes.c_char_p]; crypt.restype=ctypes.c_char_p
assert email==b'labowner@p0.invalid' and edge.startswith(b'$2b$12$') and crypt(secret,edge)==edge and crypt(b'wrong',edge)!=edge
assert all(secret not in p.read_bytes() for p in f.iterdir())
PY
mv "$site/commission.policy" "$w/original"; refuse 'missing or unsafe' commission < "$w/record"; [[ ! -e $site/commission.policy ]]
ln -s "$w/original" "$site/commission.policy"; refuse 'missing or unsafe' "$lib/site-commission" verify "$site"
# A V1 notice that happens to name the new field is not authorization. Only an
# explicit V2 record on a new capable site may select the four alternate recipes.
site=$w/v2; mkdir -p "$site/inputs"
printf '%s\n' 'owner-mail=private-delivery' 'No user agreement.' > "$w/notice"
args=(--owner-login labowner --owner-email labowner@p0.invalid --planka-notice "$w/notice" --accept-qbittorrent-notice)
python3 "$here/../commission-policy.py" "${args[@]}" "$w/v1-notice"
python3 "$here/../commission-policy.py" "${args[@]}" --private-owner-mail "$w/mail-policy"
refuse 'does not provide private owner mail' commission < "$w/mail-policy"
mkdir "$b/site-mail-templates"
commission < "$w/v1-notice"; [[ $("$lib/site-commission" value "$site" owner-mail) == off ]]
refuse 'refusing a different' commission < "$w/mail-policy"
site=$w/new-mail; mkdir -p "$site/inputs"; commission < "$w/mail-policy"
[[ $("$lib/site-commission" value "$site" owner-mail) == private-delivery ]]
"$lib/site-commission" value "$site" planka-terms | cmp - "$w/notice"
refuse 'refusing a different' commission < "$w/v1-notice"
for name in identity-runtime.env identity-realm.json mail-users.json mail-seed.json; do
    printf '%s\t0:0\t0400\tRUNTIME\n' "$name" >> "$b/site-render.tsv"
    printf '%s\tmail\tRUNTIME\tmail\tsite-render\n' "$name" >> "$b/inputs.tsv"
    printf '%s\n' default > "$b/site-templates/$name"
    printf '%s\n' '{{p0:policy:owner-email}} {{p0:hex:owner-mail-reader}}' > "$b/site-mail-templates/$name"
done
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
[[ -f $site/site-render/slots/owner-mail-reader ]]; grep -Eq '^labowner@p0.invalid [a-f0-9]{64}$' "$site/inputs/mail-users.json"
cp -a "$site" "$w/mail-restored"; "$lib/site-render" "$w/mail-restored" "$b" yes; diff -qr "$site" "$w/mail-restored"
printf x >> "$b/site-mail-templates/mail-users.json"; if "$lib/site-render" "$w/mail-restored" "$b" yes >/dev/null 2>&1; then exit 1; fi
site=$w/mail-bad; mkdir -p "$site/inputs"; sed 's/@p0.invalid/@other.invalid/' "$w/mail-policy" > "$w/nondelivery"
refuse 'invalid local owner mailbox choice' commission < "$w/nondelivery"
# V3 is a distinct, opt-in fresh-site contract. Reject duplicates/reserved names
# in the guest independently of the host encoder; preserve notice and identities.
wiki=(--private-owner-mail --wiki-roster writera editorb visitorc)
python3 "$here/../commission-policy.py" "${args[@]}" "${wiki[@]}" "$w/team"
refuse 'does not provide the requested wiki roster' commission < "$w/team"
mkdir "$b/site-wiki-templates"
for bad in 'member-b=writera' 'member-b=labowner' 'member-b=p0verify' 'member-b=not.a.login'; do
    sed "s/member-b=editorb/$bad/" "$w/team" > "$w/bad-team"
    if commission < "$w/bad-team" 2>/dev/null; then exit 1; fi
    [[ ! -e $site/commission.policy && ! -e $site/inputs/.commission.sha256 ]]
done
cp "$b/site-mail-templates/"* "$b/site-wiki-templates/"
printf '%s\n' '{{p0:policy:wiki-member-a}} {{p0:policy:wiki-member-b}} {{p0:policy:wiki-nonmember}} {{p0:uuid:wiki-member-a-sub}}' > "$b/site-wiki-templates/identity-realm.json"
commission < "$w/team"; [[ $("$lib/site-commission" value "$site" wiki-roster) == enrolled ]]
"$lib/site-commission" value "$site" planka-terms | cmp - "$w/notice"
"$lib/site-render" "$site" "$b" no; grep -Eq '^writera editorb visitorc [0-9a-f-]{36}$' "$site/inputs/identity-realm.json"
cp -a "$site" "$w/team-restored"; "$lib/site-render" "$w/team-restored" "$b" yes; diff -qr "$site" "$w/team-restored"
refuse 'refusing a different' commission < "$w/mail-policy"
# V4 is a different, fresh-only choice; never enroll the handbook roster or adopt
# existing identities. This tests the selector with synthetic recipes, not a product.
files=(--private-owner-mail --seafile-roster filereader filevisitor)
encode() { python3 "$here/../commission-policy.py" "${args[@]}" "$@"; }
encode "${files[@]}" "$w/files-policy"
for bad in 'filereader filereader' 'labowner filevisitor' 'filereader p0verify'; do
    read -r a z <<< "$bad"; if encode --private-owner-mail --seafile-roster "$a" "$z" "$w/refused" >/dev/null 2>&1; then exit 1; fi
done
if encode --seafile-roster filereader filevisitor "$w/refused" >/dev/null 2>&1 || encode "${wiki[@]}" --seafile-roster filereader filevisitor "$w/refused" >/dev/null 2>&1; then exit 1; fi
site=$w/files; mkdir -p "$site/inputs"; alt=$b/site-seafile-templates
refuse 'does not provide the requested Seafile roster' commission < "$w/files-policy"
mkdir "$alt"; refuse 'incomplete Seafile roster templates' commission < "$w/files-policy"
printf 'seafile-users.json\t0:0\t0400\tBOOTSTRAP\n' >> "$b/site-render.tsv"
printf 'seafile-users.json\tseafile\tBOOTSTRAP\tseafile-users-init\tsite-render\n' >> "$b/inputs.tsv"
printf 'owner only\n' > "$b/site-templates/seafile-users.json"
cp "$b/site-mail-templates/"* "$alt/"; cp "$b/site-templates/caddy.json" "$alt/"
printf '%s\n' '{{p0:policy:seafile-reader}} {{p0:policy:seafile-outsider}} {{p0:uuid:seafile-reader-sub}}' > "$alt/identity-realm.json"
printf '%s\n' '{{p0:policy:seafile-reader}}@p0.home.arpa {{p0:hex:seafile-reader-native}}' > "$alt/seafile-users.json"
for bad in 'seafile-reader=filevisitor' 'seafile-reader=labowner' 'seafile-reader=p0verify' 'wiki-member-a=extra'; do
    sed "s/seafile-reader=filereader/$bad/" "$w/files-policy" > "$w/bad-files"
    if commission < "$w/bad-files" 2>/dev/null; then exit 1; fi
done
[[ ! -e $site/commission.policy && ! -e $site/inputs/.commission.sha256 ]]
commission < "$w/files-policy"; [[ $("$lib/site-commission" value "$site" wiki-roster) == off && $("$lib/site-commission" value "$site" seafile-roster) == enrolled ]]
"$lib/site-commission" value "$site" planka-terms | cmp - "$w/notice"
refuse 'no wiki roster' "$lib/site-commission" value "$site" wiki-member-a
refuse 'refusing a different' commission < "$w/team"
"$lib/site-render" "$site" "$b" no; grep -Eq '^filereader filevisitor [a-f0-9-]{36}$' "$site/inputs/identity-realm.json"
grep -Eq '^filereader@p0.home.arpa [a-f0-9]{64}$' "$site/inputs/seafile-users.json"; [[ ! -e $site/site-render/slots/wiki-member-a-sub ]]
cp -a "$site" "$w/files-restored"; "$lib/site-render" "$w/files-restored" "$b" yes; diff -qr "$site" "$w/files-restored"
printf '%s\n' '{{p0:policy:seafile-reader}}' >> "$alt/caddy.json"; refuse 'foreign Seafile roster binding' "$lib/site-render" "$w/files-restored" "$b" yes
# Forgejo's separate native actors require a capable release and this exact opt-in.
site=$w/forgejo; b=$w/forgejo-bundle; mkdir -p "$site/inputs" "$b/site-templates"
printf '%s\n' owner-email owner-login > "$b/site-policy.list"
printf '%s\n' 'No product notices selected.' > "$w/forgejo-notice"
forge_args=(--owner-login labowner --owner-email labowner@p0.invalid --planka-notice "$w/forgejo-notice")
python3 "$here/../commission-policy.py" "${forge_args[@]}" --forgejo-roster "$w/forgejo-policy"
if python3 "$here/../commission-policy.py" "${forge_args[@]}" --forgejo-roster --private-owner-mail "$w/forbidden" >/dev/null 2>&1; then exit 1; fi
refuse 'release lacks the fresh Forgejo roster' commission < "$w/forgejo-policy"
mkdir "$b/site-forgejo-templates"
printf 'forgejo-migration.env\t0:0\t0400\tBOOTSTRAP\n' > "$b/site-render.tsv"
printf 'forgejo-migration.env\tforgejo\tBOOTSTRAP\tforgejo-owner-init\tsite-render\n' > "$b/inputs.tsv"
printf 'OWNER={{p0:policy:owner-login}}\n' > "$b/site-templates/forgejo-migration.env"
printf 'OWNER={{p0:policy:owner-login}}\nP0_FORGEJO_ROSTER=fresh-disposable-v1\n' > "$b/site-forgejo-templates/forgejo-migration.env"
printf '%s\n' qbt-legal >> "$b/site-policy.list"
refuse 'site not commissioned' commission < "$w/forgejo-policy"
[[ ! -e $site/commission.policy ]]
printf '%s\n' owner-email owner-login > "$b/site-policy.list"
commission < "$w/forgejo-policy"
[[ $("$lib/site-commission" value "$site" forgejo-roster) == enrolled && $("$lib/site-commission" value "$site" owner-mail) == off ]]
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
[[ $(grep -c '^P0_FORGEJO_ROSTER=fresh-disposable-v1$' "$site/inputs/forgejo-migration.env") == 1 ]]
site=$w/forgejo-base; mkdir -p "$site/inputs"
python3 "$here/../commission-policy.py" "${forge_args[@]}" "$w/forgejo-base-policy"
commission < "$w/forgejo-base-policy"; [[ $("$lib/site-commission" value "$site" forgejo-roster) == off ]]
"$lib/site-render" "$site" "$b" no; [[ $(<"$site/inputs/forgejo-migration.env") == OWNER=labowner ]]
refuse 'refusing a different' commission < "$w/forgejo-policy"
# SOGO1 keeps mail verifier inputs separate from all delivery profiles and uses
# its own scoped SQL bcrypt slots only under the admitted alternate directory.
site=$w/sogo; b=$w/sogo-bundle; mkdir -p "$site/inputs" "$b/site-templates"
printf '%s\n' owner-email owner-login > "$b/site-policy.list"
python3 "$here/../commission-policy.py" "${forge_args[@]}" --sogo-private-drafts "$w/sogo-policy"
if python3 "$here/../commission-policy.py" "${forge_args[@]}" --sogo-private-drafts --forgejo-roster "$w/forbidden" >/dev/null 2>&1; then exit 1; fi
refuse 'release lacks SOGo roster' commission < "$w/sogo-policy"
alt=$b/site-sogo-templates; mkdir "$alt"
for file in mail-users.json mail-seed.json sogo-setup.sql sogo.conf; do
    purpose=BOOTSTRAP; [[ $file != sogo.conf ]] || purpose=RUNTIME
    printf '%s\t0:0\t0400\t%s\n' "$file" "$purpose" >> "$b/site-render.tsv"
    printf '%s\tsogo\t%s\tsogo\tsite-render\n' "$file" "$purpose" >> "$b/inputs.tsv"
    printf 'default\n' > "$b/site-templates/$file"
    printf 'alternate\n' > "$alt/$file"
done
printf '%s\n' '{{p0:hex:sogo-owner}}' '{{p0:hex:sogo-outsider}}' > "$alt/mail-users.json"
printf '%s\n' '{{p0:bcrypt:sogo-owner}}' '{{p0:bcrypt:sogo-outsider}}' > "$alt/sogo-setup.sql"
commission < "$w/sogo-policy"
[[ $("$lib/site-commission" value "$site" sogo-owner) == groupwriter && $("$lib/site-commission" value "$site" forgejo-roster) == off ]]
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
python3 - "$site" <<'PY'
import ctypes,pathlib,sys
site=pathlib.Path(sys.argv[1]); users=(site/'inputs/mail-users.json').read_bytes().splitlines()
assert len(set(users))==2 and all(len(p)==64 for p in users)
verifiers=(site/'inputs/sogo-setup.sql').read_bytes().splitlines()
crypt=ctypes.CDLL('libcrypt.so.1').crypt; crypt.argtypes=[ctypes.c_char_p,ctypes.c_char_p]; crypt.restype=ctypes.c_char_p
assert all(v.startswith(b'$2b$12$') and crypt(p,v)==v and crypt(q,v)!=v for p,q,v in zip(users,users[::-1],verifiers,strict=True))
PY
# A draft site cannot be upgraded into a sender. Delivery needs a separate
# selection and policy, and never produces the verification or draft roster.
python3 "$here/../commission-policy.py" "${forge_args[@]}" --sogo-local-delivery "$w/localmail-policy"
refuse 'release lacks SOGo roster' commission < "$w/localmail-policy"
mkdir "$b/site-localmail-templates"; cp -- "$alt/"* "$b/site-localmail-templates/"
refuse 'refusing a different' commission < "$w/localmail-policy"
site=$w/localmail; mkdir -p "$site/inputs"; commission < "$w/localmail-policy"
[[ $("$lib/site-commission" value "$site" localmail-bob) == bob && $("$lib/site-commission" value "$site" sogo-roster) == off && $("$lib/site-commission" value "$site" owner-mail) == off ]]
refuse 'foreign native verifier binding' "$lib/site-render" "$site" "$b" no
# The draft and delivery OIDC variants require different commissioned policy.
site=$w/sogo-oidc-delivery; b=$w/sogo-oidc-bundle
mkdir -p "$site/inputs" "$b/site-templates" "$b/site-sogo-sso-templates" "$b/site-mail-templates"
for file in identity-realm.json identity-runtime.env mail-seed.json mail-users.json sogo-setup.sql sogo.conf; do
    printf 'fixture\n' > "$b/site-sogo-sso-templates/$file"
done
python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail --sogo-sso-drafts "$w/sogo-oidc-draft-policy"
python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail --sogo-sso-delivery "$w/sogo-oidc-delivery-policy"
printf '%s\n' owner-email owner-login sogo-sso-roster > "$b/site-policy.list"
refuse 'requires matching SOGOSSO1' commission < "$w/sogo-oidc-delivery-policy"
printf '%s\n' owner-email owner-login sogo-local-sso-roster > "$b/site-policy.list"
refuse 'requires matching SOGOSSO1' commission < "$w/sogo-oidc-draft-policy"
commission < "$w/sogo-oidc-delivery-policy"
[[ $("$lib/site-commission" value "$site" sogo-oidc-reader) == sogoreader && $("$lib/site-commission" value "$site" sogo-sso-roster) == delivery ]]
# Dedicated metrics visitor requires its exact private-mail alternate, not an
# inferred or mixed roster. The mounted controls do not send or redeem mail.
site=$w/metrics; b=$w/metrics-bundle; mkdir -p "$site/inputs" "$b/site-templates" "$b/site-mail-templates"
printf '%s\n' owner-email owner-login > "$b/site-policy.list"
python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail --prometheus-roster "$w/metrics-policy"
if python3 "$here/../commission-policy.py" "${forge_args[@]}" --prometheus-roster "$w/forbidden" >/dev/null 2>&1; then exit 1; fi
refuse 'missing Prometheus roster' commission < "$w/metrics-policy"
alt=$b/site-prometheus-templates; mkdir "$alt"
refuse 'incomplete Prometheus roster' commission < "$w/metrics-policy"
for file in identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
    printf '%s\t0:0\t0400\tRUNTIME\n' "$file" >> "$b/site-render.tsv"
    printf '%s\tmail\tRUNTIME\tmail\tsite-render\n' "$file" >> "$b/inputs.tsv"
    printf 'default\n' > "$b/site-templates/$file"
    printf 'alternate\n' > "$alt/$file"
done
printf '%s\n' '{{p0:policy:prometheus-excluded}} {{p0:uuid:prometheus-excluded-sub}}' > "$alt/identity-realm.json"
commission < "$w/metrics-policy"
[[ $("$lib/site-commission" value "$site" prometheus-excluded) == metricsvisitor && $("$lib/site-commission" value "$site" wiki-roster) == off ]]
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
grep -Eq '^metricsvisitor [a-f0-9-]{36}$' "$site/inputs/identity-realm.json"
python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail "$w/metrics-owner-only"
refuse 'refusing a different' commission < "$w/metrics-owner-only"
# Reciprocal chat media requires the exact MAS1 profile; normal media must
# refuse it. This offline check does not authorize, create or link a MAS user.
site=$w/mas; b=$w/mas-bundle; mkdir -p "$site/inputs" "$b/site-templates" "$b/site-mail-templates"
printf '%s\n' owner-email owner-login > "$b/site-policy.list"
mas=(--private-owner-mail --mas-roster matrixalice matrixbob matrixvisitor)
python3 "$here/../commission-policy.py" "${forge_args[@]}" "${mas[@]}" "$w/mas-policy"
refuse 'release does not declare the disposable chat peer' commission < "$w/mas-policy"
printf '%s\n' mas-roster >> "$b/site-policy.list"
refuse 'disposable chat image requires fresh MAS enrollment' commission < "$w/metrics-owner-only"
refuse 'release has no disposable MAS roster' commission < "$w/mas-policy"
alt=$b/site-mas-templates; mkdir "$alt"
for file in identity-realm.json identity-runtime.env mail-seed.json mail-users.json mas.yaml; do
    printf '%s\t0:0\t0400\tRUNTIME\n' "$file" >> "$b/site-render.tsv"
    printf '%s\tmas\tRUNTIME\tmas\tsite-render\n' "$file" >> "$b/inputs.tsv"
    printf 'default\n' > "$b/site-templates/$file"
    printf 'alternate\n' > "$alt/$file"
done
printf '%s\n' '{{p0:policy:mas-member-a}} {{p0:uuid:mas-member-a-sub}}' '{{p0:policy:mas-member-b}} {{p0:uuid:mas-member-b-sub}}' > "$alt/mas.yaml"
commission < "$w/mas-policy"
[[ $("$lib/site-commission" value "$site" mas-nonmember) == matrixvisitor && $("$lib/site-commission" value "$site" prometheus-roster) == off ]]
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
[[ $(grep -Ec '^matrix(alice|bob) [a-f0-9-]{36}$' "$site/inputs/mas.yaml") == 2 ]]
! grep -q matrixvisitor "$site/inputs/mas.yaml"
cp -a "$site" "$w/mas-restored"; "$lib/site-render" "$w/mas-restored" "$b" yes; diff -qr "$site" "$w/mas-restored"
element=(--private-owner-mail --element-roster elementalice elementbob elementvisitor)
python3 "$here/../commission-policy.py" "${forge_args[@]}" "${element[@]}" "$w/element-policy"
if python3 "$here/../commission-policy.py" "${forge_args[@]}" "${element[@]}" --mas-roster matrixalice matrixbob matrixvisitor "$w/forbidden" >/dev/null 2>&1; then exit 1; fi
refuse 'disposable chat image requires fresh MAS enrollment' commission < "$w/element-policy"
site=$w/element; mkdir -p "$site/inputs"
printf '%s\n' owner-email owner-login element-roster > "$b/site-policy.list"
refuse 'release does not declare the disposable chat peer' commission < "$w/mas-policy"
refuse 'disposable Element image requires fresh Element enrollment' commission < "$w/metrics-owner-only"
refuse 'release has no disposable Element roster' commission < "$w/element-policy"
cp -a "$alt" "$b/site-element-templates"
printf '%s\n' '{{p0:policy:element-member-a}}' '{{p0:policy:element-member-b}}' '{{p0:policy:element-nonmember}}' > "$b/site-element-templates/mas.yaml"
commission < "$w/element-policy"
[[ $("$lib/site-commission" value "$site" element-nonmember) == elementvisitor && $("$lib/site-commission" value "$site" mas-roster) == off ]]
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
[[ $(<"$site/inputs/mas.yaml") == $'elementalice\nelementbob\nelementvisitor' ]]
# Hub alternate is explicit, versioned and exclusive; no existing site can
# switch into it. Only these synthetic renderer inputs are created here.
site=$w/hub; b=$w/hub-bundle; mkdir -p "$site/inputs" "$b/site-templates" "$b/site-mail-templates"
printf '%s\n' owner-email owner-login > "$b/site-policy.list"
python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail --hub-roster "$w/hub-policy"
refuse 'release lacks Hub roster support' commission < "$w/hub-policy"
alt=$b/site-hub-templates; mkdir "$alt"
refuse 'incomplete Hub roster templates' commission < "$w/hub-policy"
for file in identity-realm.json identity-runtime.env mail-seed.json mail-users.json caddy.json jupyterhub-hub-settings.json; do
    printf '%s\t0:0\t0400\tRUNTIME\n' "$file" >> "$b/site-render.tsv"
    printf '%s\thub\tRUNTIME\thub\tsite-render\n' "$file" >> "$b/inputs.tsv"
    printf 'default\n' > "$b/site-templates/$file"
    printf 'alternate\n' > "$alt/$file"
done
printf '%s\n' '{{p0:policy:hub-alice}} {{p0:uuid:hub-alice-sub}}' '{{p0:policy:hub-bob}} {{p0:uuid:hub-bob-sub}}' '{{p0:policy:hub-outsider}} {{p0:uuid:hub-outsider-sub}}' > "$alt/identity-realm.json"
printf '%s\n' '{{p0:hex:hub-roster-edge-proof}}' > "$alt/caddy.json"
printf '%s\n' '{{p0:hex:hub-roster-edge-proof}}' '{{p0:hex:hub-alice-native}}' > "$alt/jupyterhub-hub-settings.json"
commission < "$w/hub-policy"
[[ $("$lib/site-commission" value "$site" hub-roster) == enrolled && $("$lib/site-commission" value "$site" element-roster) == off ]]
refuse 'refusing a different' commission < "$w/metrics-owner-only"
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
[[ $(grep -Ec '^(alice|bob|outsider) [a-f0-9-]{36}$' "$site/inputs/identity-realm.json") == 3 ]]
[[ $(<"$site/inputs/caddy.json") == "$(head -n 1 "$site/inputs/jupyterhub-hub-settings.json")" ]]
cp -a "$site" "$w/hub-restored"; "$lib/site-render" "$w/hub-restored" "$b" yes; diff -qr "$site" "$w/hub-restored"
# Separate Grafana profile never selects the default, metrics visitor or other mail rosters.
site=$w/grafana; b=$w/grafana-bundle; mkdir -p "$site/inputs" "$b/site-templates" "$b/site-mail-templates"
printf '%s\n' owner-email owner-login > "$b/site-policy.list"
grafana=(--private-owner-mail --grafana-roster grafanaeditor grafanaviewer)
python3 "$here/../commission-policy.py" "${forge_args[@]}" "${grafana[@]}" "$w/grafana-policy"
refuse 'release lacks Grafana roster support' commission < "$w/grafana-policy"
alt=$b/site-grafana-templates; mkdir "$alt"
refuse 'incomplete Grafana roster templates' commission < "$w/grafana-policy"
if python3 "$here/../commission-policy.py" "${forge_args[@]}" "${grafana[@]}" --prometheus-roster "$w/forbidden" >/dev/null 2>&1; then exit 1; fi
if python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail --grafana-roster grafanaeditor grafanaeditor "$w/forbidden" >/dev/null 2>&1; then exit 1; fi
for file in identity-realm.json identity-runtime.env mail-seed.json mail-users.json caddy.json; do
    printf '%s\t0:0\t0400\tRUNTIME\n' "$file" >> "$b/site-render.tsv"
    printf '%s\tgrafana\tRUNTIME\tgrafana\tsite-render\n' "$file" >> "$b/inputs.tsv"
    printf 'default\n' > "$b/site-templates/$file"
    printf 'alternate\n' > "$alt/$file"
done
printf '%s\n' '{{p0:policy:grafana-maintainer}} {{p0:uuid:grafana-maintainer-sub}}' '{{p0:policy:grafana-viewer}} {{p0:uuid:grafana-viewer-sub}}' > "$alt/identity-realm.json"
commission < "$w/grafana-policy"
[[ $("$lib/site-commission" value "$site" grafana-roster) == enrolled && $("$lib/site-commission" value "$site" prometheus-roster) == off ]]
refuse 'refusing a different' commission < "$w/metrics-owner-only"
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
[[ $(grep -Ec '^grafana(editor|viewer) [a-f0-9-]{36}$' "$site/inputs/identity-realm.json") == 2 ]]
cp -a "$site" "$w/grafana-restored"; "$lib/site-render" "$w/grafana-restored" "$b" yes; diff -qr "$site" "$w/grafana-restored"
# SEARCH1 is fresh, mutually exclusive and does not select an alternate Caddyfile.
site=$w/search; b=$w/search-bundle; mkdir -p "$site/inputs" "$b/site-templates" "$b/site-mail-templates"
printf '%s\n' owner-email owner-login > "$b/site-policy.list"
search_policy() { python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail --search-roster "$@"; }
search_policy searchreader searchvisitor "$w/search-policy"
refuse 'distinct non-reserved' search_policy labowner searchvisitor "$w/collision"
refuse 'release lacks search roster' commission < "$w/search-policy"
alt=$b/site-search-templates; mkdir "$alt"; refuse 'incomplete search roster' commission < "$w/search-policy"
for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json caddy.json; do
    printf '%s\t0:0\t0400\tRUNTIME\n' "$name" >> "$b/site-render.tsv"
    printf '%s\tkeycloak\tRUNTIME\tkeycloak\tsite-render\n' "$name" >> "$b/inputs.tsv"
    printf 'unchanged\n' > "$b/site-templates/$name"
    if [[ $name != caddy.json ]]; then printf 'search\n' > "$alt/$name"; fi
done
{ cat "$w/search-policy"; printf 'wiki-member-a=foreign\n'; } > "$w/search-mixed"
refuse 'mixed search commissioning fields' commission < "$w/search-mixed"
printf '%s\n' '{{p0:policy:search-reader}} {{p0:policy:search-excluded}}' > "$alt/identity-realm.json"
commission < "$w/search-policy"; [[ $("$lib/site-commission" value "$site" search-roster) == enrolled ]]
refuse 'refusing a different' commission < "$w/metrics-owner-only"
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
grep -Fxq 'searchreader searchvisitor' "$site/inputs/identity-realm.json"
cmp "$b/site-templates/caddy.json" "$site/inputs/caddy.json"
# Peer opt-in is independent of legal consent and capabilities cannot be inherited.
site=$w/qbt; b=$w/qbt-bundle; mkdir -p "$site/inputs" "$b/site-mail-templates"
printf '%s\n' owner-email owner-login qbt-legal > "$b/site-policy.list"
python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail --qbittorrent-private-peer "$w/qbt-policy"
grep -Fxq 'qbittorrent=not-accepted' "$w/qbt-policy"
grep -Fxq 'qbt-fixture=temporary-private-original-v1' "$w/qbt-policy"
refuse 'release lacks the disposable qBittorrent peer profile' commission < "$w/qbt-policy"
printf '%s\n' qbt-private-peer >> "$b/site-policy.list"
refuse 'requires fresh QBITTORRENT1' commission < "$w/metrics-owner-only"
refuse 'site not commissioned' commission < "$w/qbt-policy"
[[ ! -e $site/commission.policy && ! -e $site/inputs/.commission.sha256 ]]
{ cat "$w/qbt-policy"; printf 'grafana-maintainer=other\n'; } > "$w/qbt-mixed"
refuse 'mixed qBittorrent commissioning fields' commission < "$w/qbt-mixed"
if python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail --qbittorrent-private-peer --prometheus-roster "$w/forbidden" >/dev/null 2>&1; then exit 1; fi
# CHORE1 supplies two additional logins, not a shared circle or a completed chore.
site=$w/chores; b=$w/chores-bundle; mkdir -p "$site/inputs" "$b/site-templates" "$b/site-mail-templates"
printf '%s\n' owner-email owner-login > "$b/site-policy.list"
chore_policy() { python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail --donetick-roster "$@"; }
chore_policy taskdoer taskvisitor "$w/chores-policy"
refuse 'release lacks the disposable chore roster profile' commission < "$w/chores-policy"
printf '%s\n' chore-roster >> "$b/site-policy.list"
refuse 'requires fresh CHORE1' commission < "$w/metrics-owner-only"
refuse 'release lacks chore roster templates' commission < "$w/chores-policy"
alt=$b/site-chore-templates; mkdir "$alt"; refuse 'incomplete chore roster templates' commission < "$w/chores-policy"
for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json donetick-actor-enroll.env donetick-outsider-signup.json donetick-app-nonmember-signup.json caddy.json; do
    printf '%s\t0:0\t0400\tRUNTIME\n' "$name" >> "$b/site-render.tsv"
    printf '%s\tdonetick\tRUNTIME\tdonetick\tsite-render\n' "$name" >> "$b/inputs.tsv"
    printf 'default\n' > "$b/site-templates/$name"
    if [[ $name != caddy.json ]]; then printf 'alternate\n' > "$alt/$name"; fi
done
printf '%s\n' '{{p0:policy:chore-assignee}}' > "$alt/donetick-outsider-signup.json"
printf '%s\n' '{{p0:policy:chore-visitor}}' > "$alt/donetick-app-nonmember-signup.json"
awk '{print} END {print "finance-peer=foreign"}' "$w/chores-policy" > "$w/chores-mixed"
refuse 'mixed chore commissioning fields' commission < "$w/chores-mixed"
sed 's/chore-visitor=taskvisitor/chore-visitor=taskdoer/' "$w/chores-policy" > "$w/chores-duplicate"
refuse 'duplicate chore principal' commission < "$w/chores-duplicate"
[[ ! -e $site/commission.policy && ! -e $site/inputs/.commission.sha256 ]]
commission < "$w/chores-policy"; chore_policy otherdoer taskvisitor "$w/chores-other"
refuse 'refusing a different' commission < "$w/chores-other"
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
grep -Fxq taskdoer "$site/inputs/donetick-outsider-signup.json"; grep -Fxq taskvisitor "$site/inputs/donetick-app-nonmember-signup.json"
cmp "$b/site-templates/caddy.json" "$site/inputs/caddy.json"
# CHORENATIVE1 must never select CHORE1 (including the reverse mismatch).
python3 "$here/../commission-policy.py" "${forge_args[@]}" --donetick-native-roster taskdoer taskvisitor "$w/native-chores"
refuse 'requires fresh CHORE1' commission < "$w/native-chores"
site=$w/native-chores-site; b=$w/native-chores-bundle; mkdir -p "$site/inputs" "$b/site-templates" "$b/site-chore-native-templates"
printf '%s\n' owner-email owner-login chore-native-roster > "$b/site-policy.list"
refuse 'requires fresh CHORENATIVE1' commission < "$w/chores-policy"
refuse 'incomplete native chore roster' commission < "$w/native-chores"
for name in donetick-actor-enroll.env donetick-outsider-signup.json donetick-app-nonmember-signup.json; do
    printf '%s\t0:0\t0400\tBOOTSTRAP\n' "$name" >> "$b/site-render.tsv"
    printf '%s\tdonetick\tBOOTSTRAP\tdonetick-actors-init\tsite-render\n' "$name" >> "$b/inputs.tsv"
    printf 'default\n' > "$b/site-templates/$name"
    cp "$alt/$name" "$b/site-chore-native-templates/$name"
done
commission < "$w/native-chores"
[[ $("$lib/site-commission" value "$site" owner-mail) == off ]]
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
grep -Fxq taskdoer "$site/inputs/donetick-outsider-signup.json"; grep -Fxq taskvisitor "$site/inputs/donetick-app-nonmember-signup.json"
# FINANCE1: add one ordinary issuer/mail user only, never select an alternate proxy or ledger.
site=$w/finance; b=$w/finance-bundle; mkdir -p "$site/inputs" "$b/site-templates" "$b/site-mail-templates"
printf '%s\n' owner-email owner-login > "$b/site-policy.list"
finance_policy() { python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail --finance-peer "$@"; }
finance_policy ledgerpeer "$w/finance-policy"
refuse 'release lacks the disposable finance roster profile' commission < "$w/finance-policy"
printf '%s\n' finance-roster >> "$b/site-policy.list"
refuse 'requires fresh FINANCE1' commission < "$w/metrics-owner-only"
refuse 'release lacks finance roster templates' commission < "$w/finance-policy"
alt=$b/site-finance-templates; mkdir "$alt"; refuse 'incomplete finance roster templates' commission < "$w/finance-policy"
for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json caddy.json; do
    printf '%s\t0:0\t0400\tRUNTIME\n' "$name" >> "$b/site-render.tsv"
    printf '%s\tkeycloak\tRUNTIME\tkeycloak\tsite-render\n' "$name" >> "$b/inputs.tsv"
    printf 'default\n' > "$b/site-templates/$name"
    if [[ $name != caddy.json ]]; then printf 'finance\n' > "$alt/$name"; fi
done
{ printf '%s\n' '{{p0:policy:finance-peer}}'; } > "$alt/identity-realm.json"
{ head -n 6 "$w/finance-policy"; printf 'search-reader=foreign\n'; tail -n +7 "$w/finance-policy"; } > "$w/finance-mixed"
refuse 'mixed finance commissioning fields' commission < "$w/finance-mixed"
commission < "$w/finance-policy"; [[ $("$lib/site-commission" value "$site" finance-peer) == ledgerpeer ]]
finance_policy otherpeer "$w/finance-other"; refuse 'refusing a different' commission < "$w/finance-other"
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
grep -Fxq ledgerpeer "$site/inputs/identity-realm.json"; cmp "$b/site-templates/caddy.json" "$site/inputs/caddy.json"
# ERP1 chooses exactly one scoped visitor roster, not a setup or Company receipt.
site=$w/erp; b=$w/erp-bundle; mkdir -p "$site/inputs" "$b/site-templates" "$b/site-mail-templates"
printf '%s\n' owner-email owner-login > "$b/site-policy.list"
python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail --erp-roster deskvisitor "$w/erp-policy"
grep -Fxq 'qbittorrent=not-accepted' "$w/erp-policy"
refuse 'release lacks the disposable ERP roster profile' commission < "$w/erp-policy"
printf '%s\n' erp-roster >> "$b/site-policy.list"
refuse 'requires fresh ERP1' commission < "$w/metrics-owner-only"
refuse 'release lacks ERP roster templates' commission < "$w/erp-policy"
alt=$b/site-erp-templates; mkdir "$alt"
refuse 'incomplete ERP roster templates' commission < "$w/erp-policy"
{ cat "$w/erp-policy"; printf 'grafana-maintainer=other\n'; } > "$w/erp-mixed"
refuse 'mixed ERP commissioning fields' commission < "$w/erp-mixed"
if python3 "$here/../commission-policy.py" "${forge_args[@]}" --private-owner-mail --erp-roster labowner "$w/forbidden" >/dev/null 2>&1; then exit 1; fi
for file in identity-realm.json identity-runtime.env mail-seed.json mail-users.json caddy.json erp-site-bootstrap.env; do
    printf '%s\t0:0\t0400\tRUNTIME\n' "$file" >> "$b/site-render.tsv"
    printf '%s\terpnext\tRUNTIME\terpnext\tsite-render\n' "$file" >> "$b/inputs.tsv"
    printf 'default\n' > "$b/site-templates/$file"
    printf 'alternate\n' > "$alt/$file"
done
printf '%s\n' '{{p0:policy:erp-restricted}} {{p0:uuid:erp-restricted-sub}}' > "$alt/identity-realm.json"
printf '%s\n' 'ERP_VISITOR_LOGIN={{p0:policy:erp-restricted}}' 'ERP_VISITOR_PASSWORD={{p0:hex:erp-restricted-native}}' > "$alt/erp-site-bootstrap.env"
commission < "$w/erp-policy"
[[ $("$lib/site-commission" value "$site" erp-roster) == enrolled && $("$lib/site-commission" value "$site" grafana-roster) == off ]]
refuse 'requires fresh ERP1' commission < "$w/metrics-owner-only"
awk '{ sub(/^erp-restricted=deskvisitor$/, "erp-restricted=otherdesk"); print }' "$w/erp-policy" > "$w/erp-different"
refuse 'refusing a different' commission < "$w/erp-different"
"$lib/site-render" "$site" "$b" no; "$lib/site-render" "$site" "$b" yes
grep -Eq '^deskvisitor [a-f0-9-]{36}$' "$site/inputs/identity-realm.json"
grep -Fxq 'ERP_VISITOR_LOGIN=deskvisitor' "$site/inputs/erp-site-bootstrap.env"
cp -a "$site" "$w/erp-restored"; "$lib/site-render" "$w/erp-restored" "$b" yes; diff -qr "$site" "$w/erp-restored"
echo 'PASS: explicit commissioning, no consent by default, immutable owner/terms, rendered reuse and restore, paired native PBKDF2 and bcrypt verification.'

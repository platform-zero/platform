#!/bin/bash
# Offline only. Inputs: compiled FULLSSO13 domain bundle and separate export.
# Never touch a real site; the synthetic claim and all derived bytes stay in /tmp.
set -euo pipefail
umask 077
# Check the visible filesystem, even when the namespace overmounts a host tmpfs.
[[ $# == 2 && $(stat -fc %T /tmp) == tmpfs && $(stat -c %d /tmp) != "$(stat -c %d /)" ]]
if (( EUID != 0 )); then exec fakeroot -- bash "$0" "$@"; fi
here=$(realpath -e "$(dirname "$0")/..")
base=$(realpath -e "$1"); export_dir=$(realpath -e "$2")
w=$(mktemp -d /tmp/owner-test.XXXXXXXX);trap 'rm -rf -- "$w"' EXIT
bundle=$w/bundle; site=$w/site; lib=$w/lib
mkdir -p "$site/inputs" "$lib" "$bundle"
for name in site-commission site-render site-vapid; do install -m755 "$here/guest/$name.sh" "$lib/$name"; done
install -m555 "$here/domain/owner_release.py" "$lib/check-operator-profile"
cc -std=c11 -O2 -Wall -Wextra -Werror -o "$lib/site-password" "$here/guest/site-password.c" -lcrypt -lcrypto
cmp "$base/site-render.tsv" "$export_dir/site-render.tsv"
cmp "$base/inputs.tsv" "$export_dir/inputs.tsv"
cmp "$base/site-full-sso-templates/identity-realm.json" "$export_dir/site-full-sso-templates/identity-realm.json"
cp "$base"/{inputs.tsv,site-render.tsv} "$bundle/"
python3 -IB - "$here/domain" "$base" "$bundle" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from fixtures import stage
stage(*map(Path, sys.argv[2:]))
PY
[[ -z $(find "$bundle" -mindepth 2 -type f -print -quit) ]]
cp -r "$export_dir"/{site-operator-sso-templates,site-operator-sso.json,site-operator-policy.list} "$bundle/"
"$lib/check-operator-profile" --installed "$bundle"
touch "$bundle/site-full-sso-templates/unexpected"
if "$lib/check-operator-profile" --installed "$bundle" >/dev/null 2>&1; then exit 1; fi
rm "$bundle/site-full-sso-templates/unexpected"
# Fixed disposable unit-test bytes, not operator consent or a deployable credential.
printf '%s\n' P0-COMMISSION-OWNER1 owner-login=scopeowner owner-email=scopeowner@p0.invalid qbittorrent=accept-notice owner-mail=private-delivery \
    'Synthetic renderer test. Not a site or a user agreement.' >"$w/record"
"$lib/site-commission" enroll "$site" "$bundle/site-policy.list" <"$w/record"
[[ $("$lib/site-commission" profile "$site" "$bundle/site-policy.list") == operator-only-sso-v1 ]]
# PKI is a history marker: like the appliance, enroll before creating it.
mkdir -p "$site/pki/mail"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=synthetic-mail.p0.invalid \
    -keyout "$site/pki/mail/key.pem" -out "$site/pki/mail/cert.pem" >/dev/null 2>&1
chmod 400 "$site/pki/mail/"{cert,key}.pem
render(){ "$lib/site-render" "$site" "$bundle" "$1" >"$w/status" 2>&1; }
original(){ (cd "$site";find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum); }
render no || { echo 'first render refused' >&2; exit 1; }
original >"$w/original"
render yes || { echo 'return render refused' >&2; exit 1; }
original | cmp -s - "$w/original"
python3 -IB - "$site" "$lib/site-password" "$bundle" <<'PY'
import json, subprocess as sp, sys
from pathlib import Path
site,helper,bundle=map(Path,sys.argv[1:]); inputs=site/'inputs'; slots=site/'site-render/slots'
def data(file):return json.loads((inputs/file).read_bytes())
rows=[line.split('\t')[0] for line in (bundle/'site-render.tsv').read_text().splitlines()]
assert len(rows)==len(set(rows))==143 and all((inputs/name).stat().st_size for name in rows)
owner,=data('identity-realm.json')['users'];sub=owner['id']
assert owner['username']=='scopeowner' and owner['emailVerified'] is False
assert owner['groups']==['/operators','/users','/developers','/grafana-editors']
assert data('planka-oidc-subjects.json')==dict(owner=dict(email=owner['email'],subject=sub),people=[],profile='operator-only-v1')
assert data('jupyterhub-hub-settings.json')['hubOidc']['subjects']=={'p0-notebook-owner':sub}
assert data('seafile-oidc.json')['subjects']=={sub:owner['email']}
assert data('donetick-owner-signup.json')['subject']==sub
assert data('wikijs-members.json')=={'p0-operator':sub}
assert data('jellyfin-oidc-subjects.json')==data('homeassistant-oidc-subjects.json')==dict(owner=sub)
assert data('mastodon-oidc-subjects.json')==dict(owner=sub,profile='operator-only-v1')
mas=(inputs/'mas.yaml').read_text();assert f'"scopeowner" if user.sub == "{sub}" else "mas_not_enrolled"' in mas
assert "literals: ['scopeowner']" in mas
users=data('mail-users.json'); pwd=(slots/'sogo-site-operator').read_bytes(); salt=(slots/'sogo-site-operator-bcrypt-salt').read_bytes()
assert set(users)=={'mailbox','sender','groupoperator'} and len(set(users.values()))==3 and pwd.hex()==users['groupoperator']
hashed=sp.check_output([helper,'bcrypt'],input=pwd+salt[:16]); assert hashed in (inputs/'sogo-setup.sql').read_bytes()
env=(inputs/'sogo-session.env').read_text().splitlines(); assert f'P0_SOGO_OWNER_SUB={sub}' in env and f'P0_SOGO_OWNER_PASS={pwd.hex()}' in env
assert b'ERP_SITE_PROFILE=operator-pending-setup-v1\n' in (inputs/'erp-site-bootstrap.env').read_bytes()
assert b'INSERT INTO' not in (inputs/'corpus-db-setup.sql').read_bytes()
assert b'engine: p0_corpus' in (inputs/'searxng-settings.yml').read_bytes()
PY
for file in "$lib/check-operator-profile" "$bundle/site-operator-sso.json" "$bundle/site-operator-sso-templates/mas.yaml" "$site/inputs/.commission.sha256" "$site/site-render/slots/site-owner-sub";do
    mv "$file" "$w/absent"
    if render yes || [[ -e $file || -L $file ]];then echo 'regenerated or ignored missing original' >&2;exit 1;fi
    mv "$w/absent" "$file"
done
original | cmp -s - "$w/original"
echo 'PASS: synthetic OWNER1 render and identical return, one subject, no missing-input fallback. Not a boot.'

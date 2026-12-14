#!/bin/bash
# Offline public roster and enrollment controls; no domains, guest, network or credentials.
set -euo pipefail
if (( EUID != 0 )); then exec fakeroot -- bash "$0"; fi
umask 077
base=$(realpath "$(dirname "$0")/../../image")
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
export XDG_CONFIG_HOME=$work/config
cd "$work"
mkdir -p site/inputs bundle/site-{mail,element,forgejo-sso,lane-review}-templates
for sub in element forgejo-sso lane-review; do
    touch "bundle/site-$sub-templates/"{identity-realm.json,identity-runtime.env,mail-seed.json,mail-users.json}
done
touch bundle/site-element-templates/mas.yaml
printf '%s\n' 'Disposable browser test site.' >notice
printf '%s\n' owner-email owner-login element-roster forgejo-sso-roster lane-review-roster >bundle/site-policy.list
policy() {
    python3 -B "$base/commission-policy.py" --owner-login labowner --owner-email labowner@p0.invalid \
        --planka-notice notice --private-owner-mail --decline-qbittorrent-notice "$@"
}
refuse() { if "$@" >message 2>&1; then echo 'unexpected acceptance' >&2; exit 1; fi; }
commission() { bash "$base/guest/site-commission.sh" enroll site bundle/site-policy.list; }
policy --lane-review-roster record
policy --element-roster chatalice chatbob chatvisitor single
refuse policy --lane-review-roster --forgejo-sso-roster mixed
refuse commission <single
cp record changed; printf 'other=1\n' >>changed
refuse commission <changed
printf '%s\n' full-stack-sso-roster >>bundle/site-policy.list
refuse commission <record
grep -vx full-stack-sso-roster bundle/site-policy.list >filtered; mv filtered bundle/site-policy.list
mv bundle/site-lane-review-templates/identity-realm.json missing
refuse commission <record
mv missing bundle/site-lane-review-templates/identity-realm.json
[[ ! -e site/commission.policy ]]
commission <record
for role in element-roster forgejo-sso-roster lane-review-roster; do
    [[ $(bash "$base/guest/site-commission.sh" value site "$role") == enrolled ]]
done
[[ $(bash "$base/guest/site-commission.sh" value site element-member-b) == chatbob ]]
[[ $(bash "$base/guest/site-commission.sh" value site forgejo-fjcollab) == fjcollab ]]
[[ $(bash "$base/guest/site-commission.sh" value site full-stack-sso-roster) == off ]]
refuse commission <single
echo 'lane review: exact policy and incompatible enrollment denials passed'

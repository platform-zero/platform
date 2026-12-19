#!/bin/bash
# No network or appliance. Exercise the choice of profile independently of
# template admission using a small stand-in for the immutable guest checker.
set -euo pipefail
if (( EUID != 0 )); then exec fakeroot -- bash "$0"; fi
umask 077
here=$(realpath "$(dirname "$0")/..")
w=$(mktemp -d);trap 'rm -rf -- "$w"' EXIT
export XDG_CONFIG_HOME=$w/empty PYTHONDONTWRITEBYTECODE=1
b=$w/bundle;site=$w/site;release=$b/site-policy.list;cmd=$w/site-commission
mkdir -p "$site/inputs" "$b/site-mail-templates"
install -m755 "$here/guest/site-commission.sh" "$cmd"
printf '%s\n' 'Synthetic local test. No deployment or user agreement.' >"$w/notice"
make_record(){
    python3 "$here/commission-policy.py" --owner-login "$1" --owner-email "$1@p0.invalid" --planka-notice "$w/notice" "${@:2}"
}
reject(){
    local reason=$1;shift
    if "$@" >"$w/result" 2>&1;then echo 'unexpected acceptance' >&2;exit 1;fi
    grep -Fq -- "$reason" "$w/result" || { echo "missing refusal: $reason" >&2;exit 1; }
}
select_owner=(--private-owner-mail --operator-only-sso)
reject 'explicit qBittorrent' make_record testowner "${select_owner[@]}" "$w/implicit"
reject 'distinct private owner' make_record groupoperator "${select_owner[@]}" --decline-qbittorrent-notice "$w/collision"
reject 'distinct private owner' make_record testowner --operator-only-sso --decline-qbittorrent-notice "$w/missing-mail"
reject 'distinct private owner' make_record testowner "${select_owner[@]}" --disposable-openbao human --decline-qbittorrent-notice "$w/mixed"
make_record testowner --private-owner-mail --decline-qbittorrent-notice "$w/v2"
make_record testowner "${select_owner[@]}" --decline-qbittorrent-notice "$w/decline"
[[ $(head -1 "$w/decline") == P0-COMMISSION-OWNER1 ]]
printf '%s\n' owner-email owner-login planka-terms qbt-legal >"$b/site-operator-policy.list"
cp "$b/site-operator-policy.list" "$release"
enroll(){ "$cmd" enroll "$site" "$release" <"$1"; }
reject 'matching operator image' enroll "$w/decline"
printf '%s\n' full-stack-sso-roster >>"$release"
reject 'matching operator image' enroll "$w/decline"
printf '%s\n' operator-only-sso-v1 >>"$release"
reject 'mixed operator policy' enroll "$w/decline"
printf '%s\n' operator-only-sso-v1 >"$release"
reject 'no admitted operator profile' enroll "$w/decline"
printf '%s\n' '#!/bin/bash' '[[ $1 == --installed && -f $2/accepted ]]' >"$w/check-operator-profile";chmod 755 "$w/check-operator-profile"
reject 'incomplete' enroll "$w/decline"
touch "$b/accepted"
reject 'operator image requires OWNER1' enroll "$w/v2"
reject 'site not commissioned' enroll "$w/decline"
[[ ! -e $site/commission.policy && ! -e $site/inputs/.commission.sha256 ]]
# Preconstructed synthetic decision in a temporary unit-test directory only.
awk 'NR==4{$0="qbittorrent=accept-notice"}1' "$w/decline" >"$w/record"
cp "$w/record" "$w/extra";printf '%s\n' 'full-stack=unrecognized' >>"$w/extra"
reject 'mixed owner policy fields' enroll "$w/extra"
enroll "$w/record"
profile(){ "$cmd" profile "$site" "$release"; }
[[ $(profile) == operator-only-sso-v1 && $("$cmd" value "$site" full-stack-sso-roster) == off ]]
sha256sum "$site/commission.policy" "$site/inputs/.commission.sha256" >"$w/original"
rm "$b/accepted";reject 'incomplete' profile
touch "$b/accepted";cp "$b/site-operator-policy.list" "$release";reject 'matching operator image' profile
printf '%s\n' operator-only-sso-v1 >"$release"
[[ $(profile) == operator-only-sso-v1 ]]
sha256sum --quiet --check "$w/original"
echo 'PASS: explicit commissioning, no policy fallback, original choice required on return (stub checker only)'

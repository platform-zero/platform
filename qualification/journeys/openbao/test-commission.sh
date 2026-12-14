#!/bin/bash
# No VM, service or real site. Exercise the actual policy parser and renderer.
set -euo pipefail
if (( EUID != 0 )); then exec unshare --user --map-root-user --net bash "$0"; fi
umask 077
export PYTHONDONTWRITEBYTECODE=1
image=$(realpath "$(dirname "$0")/../../../image")
w=$(mktemp -d); trap 'rm -rf -- "$w"' EXIT
export XDG_CONFIG_HOME=$w/unused
b=$w/bundle
mkdir -p "$b"/{site-templates,site-mail-templates,site-openbao-templates}
for helper in site-commission site-render; do install -m 0755 "$image/guest/$helper.sh" "$w/$helper"; done
printf 'Disposable browser test site.\n' > "$w/notice"
for name in identity-realm.json identity-runtime.env mail-users.json mail-seed.json; do
    printf '%s\t0:0\t0400\tRUNTIME\n' "$name" >> "$b/site-render.tsv"
    printf '%s\tkeycloak\tRUNTIME\tkeycloak\tsite-render\n' "$name" >> "$b/inputs.tsv"
    printf 'base\n' > "$b/site-templates/$name"
    printf 'mail\n' > "$b/site-mail-templates/$name"
    printf 'bao\n' > "$b/site-openbao-templates/$name"
done
printf 'baoalice={{p0:uuid:baoalice-sub}}\nbaobob={{p0:uuid:baobob-sub}}\n{{p0:hex:oidc-keykeeper-bao-human}}\n' > "$b/site-openbao-templates/identity-realm.json"
args=(--owner-login labowner --owner-email labowner@p0.invalid --private-owner-mail --decline-qbittorrent-notice --planka-notice "$w/notice")
policy() { python3 -B "$image/commission-policy.py" "${args[@]}" "$@"; }
refuse() { if "$@" >/dev/null 2>&1; then echo 'unexpected admission' >&2; exit 1; fi; }
policy "$w/plain"
for p in human parity; do policy --disposable-openbao "$p" "$w/$p"; done
for p in human parity; do
    site=$w/site-$p; mkdir -p "$site/inputs"
    enroll=("$w/site-commission" enroll "$site" "$b/site-policy.list")
    printf 'owner-login\nowner-email\n' > "$b/site-policy.list"
    refuse "${enroll[@]}" < "$w/$p"
    printf 'openbao-%s-roster\n' "$p" >> "$b/site-policy.list"
    refuse "${enroll[@]}" < "$w/plain"
    other=human; if [[ $p == human ]]; then other=parity; fi
    refuse "${enroll[@]}" < "$w/$other"
    [[ ! -e $site/commission.policy ]]
    "${enroll[@]}" < "$w/$p"
    [[ $("$w/site-commission" value "$site" openbao-profile) == "$p" ]]
    [[ $("$w/site-commission" value "$site" baoalice) == baoalice ]]
    "$w/site-render" "$site" "$b" no
    grep -Eq '^baoalice=[a-f0-9-]{36}$' "$site/inputs/identity-realm.json"
    grep -Fxq bao "$site/inputs/mail-users.json"
    ! cmp -s "$site/site-render/slots/baoalice-sub" "$site/site-render/slots/baobob-sub"
    "$w/site-render" "$site" "$b" yes
    refuse "${enroll[@]}" < "$w/$other"
done
printf 'Disposable Bao commissioning and profile refusals OK\n'

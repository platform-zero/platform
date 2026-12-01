#!/bin/bash
# Protected local handoff of the original commissioned human login only. No network,
# secret on stdout, secret on argv, credential rotation or new grant.
set +ax
set -euo pipefail
umask 077
export LC_ALL=C
fail() { printf 'p0-owner-access: %s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 && $# == 2 ]] || fail 'usage (as root): owner-access SERVICE NEW_PRIVATE_FILE'
site=/var/lib/p0
mountpoint -q "$site" || fail 'P0SITE is not mounted'
case $1 in
    wiki-member-a-password|wiki-member-b-password|wiki-nonmember-password|wiki-member-a-reader|wiki-member-b-reader|wiki-nonmember-reader)
          slot=$1; field=${slot%-*};;
    seafile-reader-issuer|seafile-outsider-issuer|seafile-reader-mailbox|seafile-outsider-mailbox|seafile-reader-native|seafile-outsider-native)
          slot=$1; field=${slot%-*};;
    ntfy-subscriber-issuer|ntfy-visitor-issuer|ntfy-subscriber-mailbox|ntfy-visitor-mailbox|ntfy-subscriber-token|ntfy-visitor-token)
          slot=$1; field=${slot%-*};;
    alertmanager-excluded-issuer|alertmanager-excluded-mailbox) slot=$1; field=alertmanager-excluded;;
    keycloak) slot=keycloak-owner-password; field=owner-login;;
    mail) [[ $(/usr/libexec/p0/site-commission value "$site" owner-mail) == private-delivery ]] || fail 'private owner delivery was not commissioned'
          slot=owner-mail-reader; field=owner-login;;
    donetick) slot=donetick-owner; field=owner-login;;
    planka) slot=planka-owner; field=owner-email;;
    erpnext) slot=erp-owner-password; field=owner-email;;
    seafile) slot=seafile-owner-password; field=owner-email;;
    mastodon) slot=mastodon-owner-password; field=owner-email;;
    qbittorrent) slot=qbt-native; field=owner-login;;
    *) fail 'unknown local owner login (BookStack and Firefly use the commissioned OIDC identity)';;
esac
login=$(/usr/libexec/p0/site-commission value "$site" "$field")
# The local SMTP envelope alias retains the original commissioned email address.
# IMAPS uses the native mailbox login; never hand out the sender or mail administrator.
if [[ $1 == mail || $1 == alertmanager-excluded-mailbox || $1 == wiki-*-reader || $1 == seafile-*-mailbox || $1 == seafile-*-native || $1 == ntfy-*-mailbox ]]; then login+=@p0.home.arpa; fi
for dir in "$site/site-render" "$site/site-render/slots"; do
    [[ -d $dir && ! -L $dir && $(stat -c '%u:%g:%a' "$dir") == 0:0:700 ]] || fail 'unsafe or missing render custody'
done
key=$site/site-render/slots/$slot
if [[ $1 == ntfy-*-token ]]; then
    # Verify original per-person custody, not a regenerated token from a render slot.
    /usr/libexec/p0/ntfy-original verify-person "$site" "$field" || fail 'no original ntfy handoff'
    key=$site/ntfy-original/$slot
fi
[[ -f $key && ! -L $key && $(stat -c '%u:%g:%a:%h:%s' "$key") == 0:0:400:1:32 &&
   -f $site/site-render/complete && ! -L $site/site-render/complete ]] || fail 'no original credential for this selection'
# Do not publish to a recorder, tty, stdout, symlink or shared directory. Never overwrite.
path=$2; [[ $path == /* && $path != */ && ${path##*/} != .* && $path != *$'\n'* ]] || fail 'give a new absolute filename'
dir=$(dirname -- "$path")
[[ $(realpath -es -- "$dir") == "$(realpath -e -- "$dir")" && $(stat -c '%u:%g:%a' -- "$dir") == 0:0:700 ]] || fail 'output parent must be a private root-owned directory'
tmp=$(mktemp -- "$dir/.p0-owner.XXXXXXXX"); trap 'rm -f -- "$tmp"' EXIT
if [[ $1 == ntfy-*-token ]]; then
    { printf 'issuer-login=%s\nnative-login=%s\npersonal-token=' "$login" "$field"; head -c 32 -- "$key"; printf '\n'; } > "$tmp"
else
    { printf 'login=%s\ninitial-password=' "$login"; od -An -v -tx1 -- "$key" | tr -d '[:space:]'; printf '\n'; } > "$tmp"
fi
chmod 0400 "$tmp"; sync -f "$tmp"; ln -T -- "$tmp" "$path" || fail 'refusing to replace an output file'; rm -- "$tmp"; sync -f "$dir"

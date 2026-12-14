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
    wiki-native-alice|wiki-native-bob|wiki-native-visitor)
          [[ $(/usr/libexec/p0/site-commission value "$site" wiki-native-roster) == enrolled ]] || fail 'no native wiki roster'
          slot=$1; login=handbook${1#wiki-native-}@p0.invalid;;
    wiki-member-a-password|wiki-member-b-password|wiki-nonmember-password|wiki-member-a-reader|wiki-member-b-reader|wiki-nonmember-reader)
          slot=$1; field=${slot%-*};;
    seafile-reader-issuer|seafile-outsider-issuer|seafile-reader-mailbox|seafile-outsider-mailbox|seafile-reader-native|seafile-outsider-native)
          slot=$1; field=${slot%-*};;
    ntfy-subscriber-issuer|ntfy-visitor-issuer|ntfy-subscriber-mailbox|ntfy-visitor-mailbox|ntfy-subscriber-token|ntfy-visitor-token)
          slot=$1; field=${slot%-*};;
    search-reader-issuer|search-reader-mailbox|search-excluded-issuer|search-excluded-mailbox) slot=$1; field=${slot%-*};;
    qbt-operator-issuer|qbt-operator-mailbox|qbt-denied-issuer|qbt-denied-mailbox) slot=$1; field=${slot%-*};;
    chore-lead-issuer|chore-lead-mailbox|chore-assignee-issuer|chore-assignee-mailbox|chore-assignee-native|chore-visitor-issuer|chore-visitor-mailbox|chore-visitor-native) slot=$1; field=${slot%-*};;
    finance-member-native|finance-peer-native) slot=$1; field=${1%-native};;
    finance-owner-native) slot=$1; field=owner-email;;
    op-*-issuer|op-*-mailbox) slot=$1; field=${slot%-*};; # site-commission permits only the fixed cast fields
    importer-member-issuer|importer-member-mailbox|importer-peer-issuer|importer-peer-mailbox|importer-excluded-issuer|importer-excluded-mailbox) slot=$1; field=${1%-*};;
    finance-member-issuer|finance-member-mailbox|finance-peer-issuer|finance-peer-mailbox|finance-excluded-issuer|finance-excluded-mailbox) slot=$1; field=${1%-*};;
    alertmanager-excluded-issuer|alertmanager-excluded-mailbox) slot=$1; field=alertmanager-excluded;;
    mas-member-a-issuer|mas-member-b-issuer|mas-nonmember-issuer|mas-member-a-mailbox|mas-member-b-mailbox|mas-nonmember-mailbox)
          slot=$1; field=${slot%-*};;
    element-member-a-issuer|element-member-b-issuer|element-nonmember-issuer|element-member-a-mailbox|element-member-b-mailbox|element-nonmember-mailbox)
          slot=$1; field=${slot%-*};;
    seafile-writer-issuer|seafile-writer-mailbox|office-*-issuer|office-*-mailbox|files-phone-*-issuer|files-phone-*-mailbox)
          slot=$1; field=${slot%-*};;
    chat-phone-*-issuer|chat-phone-*-mailbox|call-web-*-issuer|call-web-*-mailbox|call-phone-*-issuer|call-phone-*-mailbox|grafana-excluded-issuer|grafana-excluded-mailbox)
          slot=$1; field=${slot%-*} # site-commission admits only the fixed FULLSSO3 fields
          ;;
    erp-writer-issuer|erp-writer-mailbox) slot=$1; field=erp-writer;;
    board-lead-issuer|board-lead-mailbox|board-editor-issuer|board-viewer-issuer|board-outsider-issuer|board-excluded-issuer|board-editor-mailbox|board-viewer-mailbox|board-outsider-mailbox|board-excluded-mailbox) slot=$1; field=${1%-*};;
    social-writer-issuer|social-writer-mailbox|social-phone-*-issuer|social-phone-*-mailbox) slot=$1; field=${slot%-*};;
    social-reader-issuer|social-visitor-issuer|social-excluded-issuer|social-reader-mailbox|social-visitor-mailbox|social-excluded-mailbox) slot=$1; field=${1%-*};;
    hub-notelab-issuer|hub-notelab-mailbox|hub-notevisitor-issuer|hub-notevisitor-mailbox|hub-alice-issuer|hub-bob-issuer|hub-outsider-issuer|hub-alice-mailbox|hub-bob-mailbox|hub-outsider-mailbox|hub-alice-native|hub-bob-native|hub-outsider-native)
          slot=$1; field=${slot%-*};;
    prometheus-excluded-issuer|prometheus-excluded-mailbox) slot=$1; field=prometheus-excluded;;
    sogo-oidc-visitor-issuer|sogo-oidc-visitor-mailbox|sogo-oidc-excluded-issuer|sogo-oidc-excluded-mailbox|sogo-oidc-reader-issuer|sogo-oidc-reader-mailbox) slot=$1; field=${1%-*};;
    sogo-oidc-writer-issuer|sogo-oidc-writer-mailbox|sogo-oidc-guest-issuer|sogo-oidc-guest-mailbox|sogo-oidc-draftdenied-issuer|sogo-oidc-draftdenied-mailbox|sogo-oidc-sender-issuer|sogo-oidc-sender-mailbox|sogo-oidc-receiver-issuer|sogo-oidc-receiver-mailbox|sogo-oidc-other-issuer|sogo-oidc-other-mailbox|sogo-oidc-postdenied-issuer|sogo-oidc-postdenied-mailbox) slot=$1; field=${1%-*};;
    post-writer|sogo-owner|sogo-outsider|localmail-alice|localmail-bob|localmail-outsider) slot=$1; field=$1;;
    forgejo-fjowner-issuer|forgejo-fjcollab-issuer|forgejo-fjvisitor-issuer|forgejo-fjexcluded-issuer|forgejo-fjowner-mailbox|forgejo-fjcollab-mailbox|forgejo-fjvisitor-mailbox|forgejo-fjexcluded-mailbox) slot=$1; field=${1%-*};;
    forgejo-owner-initial) login=fjowner;;
    forgejo-collaborator-initial) login=fjcollab;;
    forgejo-nonmember-initial) login=fjvisitor;;
    baoalice-issuer|baobob-issuer) field=${1%-issuer}; slot=$field-password;;
    baoalice-mailbox|baobob-mailbox) field=${1%-mailbox}; slot=$field-reader;;
    keycloak) slot=keycloak-owner-password; field=owner-login;;
    mail) [[ $(/usr/libexec/p0/site-commission value "$site" owner-mail) == private-delivery ]] || fail 'private owner delivery was not commissioned'
          slot=owner-mail-reader; field=owner-login;;
    donetick) slot=donetick-owner; field=owner-login;;
    planka) slot=planka-owner; field=owner-email;;
    erpnext) slot=erp-owner-password; field=owner-email;;
    seafile) slot=seafile-owner-password; field=owner-email;;
    mastodon) slot=mastodon-owner-password; field=owner-email;;
    qbittorrent) if grep -Fqs '"v3/qbittorrent/r1":"application_sso"' /usr/share/p0/auth-plan.json; then fail 'no native handoff on the generated SSO stack'; fi
          slot=qbt-native; field=owner-login;;
    *) fail 'unknown local owner login (BookStack and Firefly use the commissioned OIDC identity)';;
esac
if [[ $1 != forgejo-*-initial ]]; then
if [[ $1 != wiki-native-* ]]; then login=$(/usr/libexec/p0/site-commission value "$site" "$field"); fi
if [[ $1 == finance-member-native || $1 == finance-peer-native ]]; then login+=@p0.invalid; fi
# The local SMTP envelope alias retains the original commissioned email address.
# IMAPS uses the native mailbox login; never hand out the sender or mail administrator.
if [[ $1 == mail || $1 == baoalice-mailbox || $1 == baobob-mailbox || $1 == office-*-mailbox || $1 == files-phone-*-mailbox || $1 == chat-phone-*-mailbox || $1 == call-web-*-mailbox || $1 == call-phone-*-mailbox || $1 == grafana-excluded-mailbox || $1 == chore-*-mailbox || $1 == qbt-*-mailbox || $1 == erp-writer-mailbox || $1 == finance-*-mailbox || $1 == op-*-mailbox || $1 == importer-*-mailbox || $1 == forgejo-*-mailbox || $1 == search-*-mailbox || $1 == alertmanager-excluded-mailbox || $1 == wiki-*-reader || $1 == seafile-*-mailbox || $1 == seafile-*-native || $1 == ntfy-*-mailbox || $1 == prometheus-excluded-mailbox || $1 == mas-*-mailbox || $1 == element-*-mailbox || $1 == hub-*-mailbox || $1 == social-*-mailbox || $1 == board-*-mailbox || $1 == sogo-oidc-*-mailbox ]]; then login+=@p0.home.arpa; fi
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
fi
# Do not publish to a recorder, tty, stdout, symlink or shared directory. Never overwrite.
path=$2; [[ $path == /* && $path != */ && ${path##*/} != .* && $path != *$'\n'* ]] || fail 'give a new absolute filename'
dir=$(dirname -- "$path")
[[ $(realpath -es -- "$dir") == "$(realpath -e -- "$dir")" && $(stat -c '%u:%g:%a' -- "$dir") == 0:0:700 ]] || fail 'output parent must be a private root-owned directory'
[[ ! -e $path && ! -L $path ]] || fail 'refusing to replace an output file'
if [[ $1 == forgejo-*-initial ]]; then
    [[ $(/usr/libexec/p0/site-commission value "$site" forgejo-roster) == enrolled ]] || fail 'no opted-in Forgejo roster'
    unit=p0v3-vm-forgejo-owner-init; state=$site/initializers
    [[ -d $state && ! -L $state && $(stat -c '%u:%g:%a' -- "$state") == 0:0:700 ]] || fail 'unsafe initializer ledger'
    [[ -f $state/plan.tsv && ! -L $state/plan.tsv && $(stat -c '%u:%g:%a:%h' -- "$state/plan.tsv") == 0:0:400:1 ]] || fail 'unsafe initializer plan'
    cmp -s -- "$state/plan.tsv" /usr/share/p0/initializers.tsv || fail 'different initializer plan'
    identity=$(awk -F '\t' -v u="$unit" '$1==u {print $2}' "$state/plan.tsv")
    [[ $identity =~ ^[a-f0-9]{64}$ ]] || fail 'invalid initializer identity'
    for stamp in started completed; do
        f=$state/$unit.$stamp
        [[ -f $f && ! -L $f && $(stat -c '%u:%g:%a:%h:%s' -- "$f") == 0:0:600:1:65 && $(<"$f") == "$identity" ]] || fail 'uncertain original native issuance'
    done
    people=$site/volumes/forgejo-bootstrap/forgejo-people
    [[ $(realpath -e -- "$people") == "$people" && -d $people && $(stat -c '%u:%g:%a' -- "$people") == 1000:1000:700 ]] || fail 'foreign roster custody'
    intent=$people/$login.intent; result=$people/$login.result
    [[ -f $intent && ! -L $intent && $(stat -c '%u:%g:%a:%h:%s' -- "$intent") == 1000:1000:600:1:$((${#login}+1)) && $(<"$intent") == "$login" ]] || fail 'missing native roster intent'
    [[ -f $result && ! -L $result && $(stat -c '%u:%g:%a:%h' -- "$result") == 1000:1000:400:1 && $(stat -c '%s' -- "$result") -lt 512 ]] || fail 'unsafe roster result'
    # Journal before reading/releasing the one original credential. Never read the bootstrap administrator's result.
    mkdir -- "$state/$unit.$login.handoff" || fail 'original Forgejo handoff already spent'
    sync -f "$state"
    mapfile -t lines < "$result"; prefix="generated random password is '"
    [[ ${#lines[@]} == 2 && ${lines[1]} == "New user '$login' has been successfully created!" && ${lines[0]} == "$prefix"*"'" ]] || fail 'unexpected Forgejo acknowledgement'
    initial=${lines[0]#"$prefix"}; initial=${initial%\'}
    [[ ${#initial} == 64 && $initial != *[![:print:]]* ]] || fail 'invalid generated password'
fi
tmp=$(mktemp -- "$dir/.p0-owner.XXXXXXXX"); trap 'rm -f -- "$tmp"' EXIT
if [[ $1 == forgejo-*-initial ]]; then
    printf 'login=%s\ninitial-password=%s\n' "$login" "$initial" > "$tmp"
    unset initial lines
elif [[ $1 == ntfy-*-token ]]; then
    { printf 'issuer-login=%s\nnative-login=%s\npersonal-token=' "$login" "$field"; head -c 32 -- "$key"; printf '\n'; } > "$tmp"
else
    { printf 'login=%s\ninitial-password=' "$login"; od -An -v -tx1 -- "$key" | tr -d '[:space:]'; printf '\n'; } > "$tmp"
fi
chmod 0400 "$tmp"; sync -f "$tmp"; ln -T -- "$tmp" "$path" || fail 'refusing to replace an output file'; rm -- "$tmp"; sync -f "$dir"

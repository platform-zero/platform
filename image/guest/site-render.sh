#!/bin/bash
# First-boot guest helper. The caller has mounted P0SITE, created inputs/ and
# determined the site lifecycle. This is not an importer or a rotation tool.
set +ax
set -euo pipefail
shopt -s inherit_errexit nullglob dotglob
umask 077
export LC_ALL=C

die() { printf 'p0-site-render: %s\n' "$*" >&2; exit 1; }
[[ $# == 3 && $EUID == 0 ]] || die 'expected root and arguments: SITE BUNDLE yes|no'
site=$1 bundle=$2 initialized=$3
[[ $initialized == yes || $initialized == no ]] || die 'invalid lifecycle'
# Reject symlink traversal in the supplied roots as well as in our children.
check_root() {
    local physical lexical
    if ! physical=$(realpath -e -- "$1") || ! lexical=$(realpath -es -- "$1") ||
        [[ ! -d $physical || $physical != "$lexical" ]]; then die 'unsafe site or release root'; fi
    printf '%s\n' "$physical"
}
site=$(check_root "$site"); bundle=$(check_root "$bundle")
inputs=$site/inputs custody=$site/site-render templates=$bundle/site-templates
plan=$bundle/site-render.tsv bindings=$bundle/inputs.tsv

present() { [[ -e $1 || -L $1 ]]; }
single_file() { [[ ! -L $1 && -f $1 && $(stat -c '%h' -- "$1") == 1 ]]; }
private_file() {
    if ! single_file "$1" || [[ $(stat -c '%u:%g:%a' -- "$1") != "$2:$3" ]]; then die "missing or unsafe $4"; fi
}
private_dir() {
    [[ ! -L $1 && -d $1 && $(stat -c '%u:%g:%a' -- "$1") == 0:0:700 ]] || die "missing or unsafe $2 directory"
}
site_mode=$(stat -c '%a' -- "$site")
if [[ $(stat -c '%u' -- "$site") != 0 ]] || (( 8#$site_mode & 0022 )); then die 'unsafe site root permissions'; fi
private_dir "$inputs" inputs
# Share the inputs inode lock with the PKI helper. No replaceable lockfile.
exec {lock}<"$inputs"; flock -x "$lock"

# Bash normally skips NULs in read; do not let an invalid TSV normalize to a valid row.
text_manifest() {
    local _ignored
    single_file "$1" || die 'missing or unsafe manifest'
    if IFS= read -r -d '' _ignored < "$1"; then die 'NUL in manifest'; fi
}
text_manifest "$plan"; text_manifest "$bindings"
declare -A owners modes purposes bound readers slots pem_refs vapid_refs policy_refs
names=() slot_names=()
name_pattern='[a-z][a-z0-9.-]{0,79}'
id_pattern='(0|[1-9][0-9]{0,9})'
recipe_row="^($name_pattern)"$'\t'"($id_pattern:$id_pattern)"$'\t(0400|0440)\t(RUNTIME|BOOTSTRAP)$'
while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ $recipe_row ]] || die 'invalid render recipe row'
    name=${BASH_REMATCH[1]} owner=${BASH_REMATCH[2]} uid=${BASH_REMATCH[3]} gid=${BASH_REMATCH[4]}
    mode=${BASH_REMATCH[5]} purpose=${BASH_REMATCH[6]}
    if [[ ${owners[$name]+present} ]] || (( uid >= 4294967295 || gid >= 4294967295 )); then die "invalid or duplicate recipe: $name"; fi
    names+=("$name"); owners[$name]=$owner; modes[$name]=${mode#0}; purposes[$name]=$purpose
done < "$plan"
input_row="^($name_pattern)"$'\t[a-z][a-z0-9-]{0,39}\t(RUNTIME|BOOTSTRAP)\t[^\t]+\t(site|release|fresh-env|site-pki|site-render)$'
while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ $input_row ]] || die 'invalid input binding row'
    name=${BASH_REMATCH[1]} purpose=${BASH_REMATCH[2]} source=${BASH_REMATCH[3]}
    [[ ! ${bound[$name]+present} ]] || die "duplicate input binding: $name"
    bound[$name]=$source
    IFS=$'\t' read -r _ _ _ consumers _ <<< "$line"; readers[$name]=$consumers
    if [[ $source == site-render ]]; then
        [[ ${purposes[$name]-} == "$purpose" ]] || die "unbound render input or purpose mismatch: $name"
    fi
done < "$bindings"
for name in "${names[@]}"; do
    [[ ${bound[$name]-} == site-render ]] || die "undeclared render input: $name"
done
if (( ${#names[@]} == 0 )); then
    ! present "$custody" || die 'stale render custody with empty recipe'
    exit 0
fi
[[ ! -L $templates && -d $templates ]] || die 'missing or unsafe template directory'

# Only the reserved p0 opener is special; ordinary shell, Go templates, etc.
# pass through literally. Parse before touching custody, then use the same
# parser to render. NUL-delimited segments preserve even markerless binary
# bytes; no template or PEM bytes pass through command substitution.
slot_pattern='[a-z][a-z0-9-]{0,63}'
marker_prefix='\{\{[[:space:]]*p0'
marker='^\{\{p0:(hex|hex12|hex32|b64|b64url|uuid|json-pem|vapid-public|vapid-private|policy|qbt-pbkdf|bcrypt):('"$slot_pattern"')\}\}'
register_slot() {
    if [[ ! ${slots[$1]+present} ]]; then slots[$1]=1; slot_names+=("$1"); fi
}
libexec=$(dirname -- "$0")
policy_helper=$libexec/site-commission; [[ -x $policy_helper ]] || policy_helper=$libexec/site-commission.sh
selected_profile=original
if present "$site/commission.policy"; then
    selected_profile=$("$policy_helper" profile "$site" "$bundle/site-policy.list") || die 'invalid commissioned profile'
fi
case $selected_profile in
    original) ;;
    operator-only-sso-v1) templates=$bundle/site-operator-sso-templates ;;
    *) die 'unrecognized commissioned profile' ;;
esac
[[ ! -L $templates && -d $templates ]] || die 'selected template directory is not safe'
declare -A source_dir
for name in "${names[@]}"; do source_dir[$name]=$templates; done
if present "$site/commission.policy" && [[ $selected_profile == original ]]; then
    if [[ $("$policy_helper" value "$site" forgejo-roster) == enrolled ]]; then
        name=forgejo-migration.env; alternate=$bundle/site-forgejo-templates
        [[ ${purposes[$name]-} == BOOTSTRAP && -d $alternate && ! -L $alternate ]] || die 'missing original Forgejo bootstrap binding'
        source_dir[$name]=$alternate
    fi
    mail=$("$policy_helper" value "$site" owner-mail)
    localmail=$("$policy_helper" value "$site" localmail-roster)
    bao=off
    if grep -Eq '^openbao-(human|parity)-roster$' "$bundle/site-policy.list"; then
        bao=$("$policy_helper" value "$site" openbao-profile)
        [[ $mail == private-delivery && ( $bao == human || $bao == parity ) ]] &&
            grep -Fxq "openbao-$bao-roster" "$bundle/site-policy.list" || die 'missing private Bao enrollment'
    fi
    if [[ -f $site/commission.policy ]] && grep -Fxq P0-COMMISSION-LANEREVIEW1 "$site/commission.policy"; then
        grep -Fxq lane-review-roster "$bundle/site-policy.list" || die 'lane review site cannot change profiles'
    fi
    if [[ -f $site/commission.policy ]] && grep -Fxq P0-COMMISSION-WORKPLACE1 "$site/commission.policy"; then
        grep -Fxq workplace-roster "$bundle/site-policy.list" || die 'workplace site cannot change profiles'
    fi
    if grep -Exq '(full-stack-sso|lane-review|workplace)-roster' "$bundle/site-policy.list"; then
        if grep -Fxq workplace-roster "$bundle/site-policy.list"; then
            [[ $mail == private-delivery && $bao == off && $localmail == enrolled && $("$policy_helper" value "$site" workplace-roster) == enrolled ]] || die 'missing workplace enrollment'
            ! grep -Exq '(full-stack-sso|lane-review)-roster' "$bundle/site-policy.list" || die 'mixed workplace profile'
            full_dir=$bundle/site-workplace-templates
            full_profiles=(wiki hub seafile-oidc element forgejo-sso home-sso media-sso social-sso board-sso search localmail finance-native chore-native)
        elif grep -Fxq lane-review-roster "$bundle/site-policy.list"; then
            [[ $mail == private-delivery && $bao == off && $("$policy_helper" value "$site" lane-review-roster) == enrolled ]] || die 'missing lane review enrollment'
            ! grep -Fxq full-stack-sso-roster "$bundle/site-policy.list" || die 'mixed review profile'
            full_dir=$bundle/site-lane-review-templates
            full_profiles=(element forgejo-sso)
        else
            [[ $mail == private-delivery && $("$policy_helper" value "$site" full-stack-sso-roster) == enrolled ]] || die 'missing full-stack SSO enrollment'
            full_dir=$bundle/site-full-sso-templates
            full_profiles=(wiki hub prometheus sogo-sso seafile-oidc element forgejo-sso home-sso media-sso social-sso board-sso grafana-sso erp finance chore search transfer-sso)
            if [[ $bao != off ]]; then full_profiles+=(openbao); fi
        fi
        [[ -d $full_dir && ! -L $full_dir ]] || die 'missing full-stack templates'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
            [[ ${source_dir[$name]+present} && -f $full_dir/$name && ! -L $full_dir/$name ]] || die 'incomplete combined issuer/mail roster'
            source_dir[$name]=$full_dir
        done
        # Keep the original scoped source for each product-specific marker. An
        # unchanged copy of the base input (e.g. Hub ingress) is not a writer.
        for profile in "${full_profiles[@]}"; do
            alternate=$bundle/site-$profile-templates
            [[ -d $alternate && ! -L $alternate ]] || die 'missing compiled SSO roster'
            for file in "$alternate"/*; do
                name=${file##*/}
                [[ -f $file && ! -L $file && ${source_dir[$name]+present} ]] || die 'undeclared full-stack input'
                case $name in identity-realm.json|identity-runtime.env|mail-seed.json|mail-users.json) continue;; esac
                if ! cmp -s "$file" "$templates/$name"; then
                    [[ ${source_dir[$name]} == "$templates" ]] || cmp -s "$file" "${source_dir[$name]}/$name" || die 'conflicting application fixture'
                    source_dir[$name]=$alternate
                fi
            done
        done
    elif [[ $localmail == enrolled || $("$policy_helper" value "$site" sogo-roster) == enrolled ]]; then
        alternate=$bundle/site-sogo-templates
        if [[ $localmail == enrolled ]]; then alternate=$bundle/site-localmail-templates; fi
        [[ $mail == off && -d $alternate && ! -L $alternate ]] || die 'missing exclusive SOGo selection'
        for name in mail-seed.json mail-users.json sogo-setup.sql sogo.conf; do
            purpose=BOOTSTRAP; [[ $name != sogo.conf ]] || purpose=RUNTIME
            [[ ${source_dir[$name]+present} && ${purposes[$name]} == "$purpose" ]] || die 'incomplete SOGo selection'
            source_dir[$name]=$alternate
        done
    elif [[ $mail == off && $("$policy_helper" value "$site" seafile-roster) == enrolled ]]; then
        alternate=$bundle/site-seafile-native-templates
        [[ -d $alternate && ! -L $alternate && ${purposes[seafile-users.json]-} == BOOTSTRAP ]] || die 'missing native Files roster'
        source_dir[seafile-users.json]=$alternate
    elif [[ $mail == off && $("$policy_helper" value "$site" finance-roster) == enrolled ]]; then
        alternate=$bundle/site-finance-native-templates
        [[ -d $alternate && ! -L $alternate && ${purposes[firefly-onboarding.env]-} == BOOTSTRAP ]] || die 'missing native finance roster'
        source_dir[firefly-onboarding.env]=$alternate
    elif [[ $mail == off && $("$policy_helper" value "$site" erp-roster) == enrolled ]]; then
        alternate=$bundle/site-erp-native-templates
        [[ -d $alternate && ! -L $alternate && ${purposes[erp-site-bootstrap.env]-} == BOOTSTRAP ]] || die 'missing native Desk roster'
        source_dir[erp-site-bootstrap.env]=$alternate
    elif [[ $mail == off && $("$policy_helper" value "$site" chore-roster) == enrolled ]]; then
        alternate=$bundle/site-chore-native-templates
        [[ -d $alternate && ! -L $alternate ]] || die 'missing native chore roster'
        for name in donetick-actor-enroll.env donetick-outsider-signup.json donetick-app-nonmember-signup.json; do
            [[ ${purposes[$name]-} == BOOTSTRAP ]] || die 'missing native signup binding'
            source_dir[$name]=$alternate
        done
    elif [[ $mail == private-delivery ]]; then
        wiki_choice=$("$policy_helper" value "$site" wiki-roster); files_choice=$("$policy_helper" value "$site" seafile-roster)
        alternate_names=(identity-realm.json identity-runtime.env mail-seed.json mail-users.json)
        ntfy_choice=$("$policy_helper" value "$site" ntfy-roster)
        alerts_choice=$("$policy_helper" value "$site" alertmanager-roster)
        metrics_choice=$("$policy_helper" value "$site" prometheus-roster)
        chat_choice=$("$policy_helper" value "$site" mas-roster)
        element_choice=$("$policy_helper" value "$site" element-roster)
        hub_choice=$("$policy_helper" value "$site" hub-roster)
        grafana_choice=$("$policy_helper" value "$site" grafana-roster)
        erp_choice=$("$policy_helper" value "$site" erp-roster)
        case $erp_choice:$wiki_choice:$files_choice:$ntfy_choice:$alerts_choice:$metrics_choice:$chat_choice:$element_choice:$hub_choice:$grafana_choice in
            enrolled:off:off:off:off:off:off:off:off:off) alternate=$bundle/site-erp-templates; alternate_names+=(caddy.json erp-site-bootstrap.env);;
            off:off:off:enrolled:off:off:off:off:off:off) alternate=$bundle/site-ntfy-templates; alternate_names+=(caddy.json ntfy-config.yml);;
            off:off:off:off:off:off:off:off:off:off)
                case $("$policy_helper" value "$site" search-roster):$("$policy_helper" value "$site" finance-roster):$("$policy_helper" value "$site" chore-roster) in
                    enrolled:off:off) alternate=$bundle/site-search-templates;;
                    off:enrolled:off) alternate=$bundle/site-finance-templates;;
                    off:off:enrolled) alternate=$bundle/site-chore-templates; alternate_names+=(donetick-actor-enroll.env donetick-outsider-signup.json donetick-app-nonmember-signup.json);;
                    off:off:off)
                        if [[ $("$policy_helper" value "$site" sogo-sso-roster) =~ ^(enrolled|delivery)$ ]]; then
                            alternate=$bundle/site-sogo-sso-templates; alternate_names+=(sogo.conf sogo-setup.sql)
                        elif [[ $("$policy_helper" value "$site" board-sso-roster) == enrolled ]]; then
                            alternate=$bundle/site-board-sso-templates; alternate_names+=(planka-oidc-subjects.json)
                        elif [[ $("$policy_helper" value "$site" social-sso-roster) == enrolled ]]; then
                            alternate=$bundle/site-social-sso-templates; alternate_names+=(mastodon-oidc-subjects.json)
                        elif [[ $("$policy_helper" value "$site" media-sso-roster) == enrolled ]]; then
                            alternate=$bundle/site-media-sso-templates; alternate_names+=(jellyfin-oidc-subjects.json)
                        elif [[ $("$policy_helper" value "$site" home-sso-roster) == enrolled ]]; then
                            alternate=$bundle/site-home-sso-templates; alternate_names+=(homeassistant-oidc-subjects.json)
                        elif [[ $("$policy_helper" value "$site" forgejo-sso-roster) == enrolled ]]; then alternate=$bundle/site-forgejo-sso-templates
                        elif [[ $bao != off ]]; then alternate=$bundle/site-openbao-templates
                        else alternate=$bundle/site-mail-templates; fi;;
                    *) die 'invalid search/finance/chore roster';;
                esac;;
            off:enrolled:off:off:off:off:off:off:off:off) alternate=$bundle/site-wiki-templates;;
            off:off:enrolled:off:off:off:off:off:off:off)
                if [[ -d $bundle/site-seafile-oidc-templates && ! -L $bundle/site-seafile-oidc-templates ]]; then
                    alternate=$bundle/site-seafile-oidc-templates; alternate_names+=(seafile-users.json seafile-oidc.json)
                else alternate=$bundle/site-seafile-templates; alternate_names+=(caddy.json seafile-users.json); fi;;
            off:off:off:off:enrolled:off:off:off:off:off) alternate=$bundle/site-alertmanager-templates;;
            off:off:off:off:off:enrolled:off:off:off:off) alternate=$bundle/site-prometheus-templates;;
            off:off:off:off:off:off:enrolled:off:off:off) alternate=$bundle/site-mas-templates; alternate_names+=(mas.yaml);;
            off:off:off:off:off:off:off:enrolled:off:off) alternate=$bundle/site-element-templates; alternate_names+=(mas.yaml);;
            off:off:off:off:off:off:off:off:enrolled:off) alternate=$bundle/site-hub-templates; alternate_names+=(caddy.json jupyterhub-hub-settings.json);;
            off:off:off:off:off:off:off:off:off:enrolled)
                if grep -Fxq grafana-sso-roster "$bundle/site-policy.list"; then alternate=$bundle/site-grafana-sso-templates
                else alternate=$bundle/site-grafana-templates; alternate_names+=(caddy.json); fi;;
            *) die 'invalid roster selection';;
        esac
        [[ -d $alternate && ! -L $alternate ]] || die 'missing selected owner mail templates'
        for name in "${alternate_names[@]}"; do
            [[ ${source_dir[$name]+present} ]] || die 'incomplete owner mail selection'
            source_dir[$name]=$alternate
        done
    else [[ $mail == off ]] || die 'invalid owner mail choice'; fi
fi
password_helper=$libexec/site-password
walk_template() {
    local name=$1 phase=$2 text nul prefix literal token format slot
    while :; do
        nul=no
        if IFS= read -r -d '' text; then nul=yes; elif [[ -z $text ]]; then break; fi
        while [[ $text =~ $marker_prefix ]]; do
            prefix=${BASH_REMATCH[0]}
            literal=${text%%"$prefix"*}
            text=${text#"$literal"}
            [[ $text =~ $marker ]] || die "malformed render marker in $name"
            token=${BASH_REMATCH[0]} format=${BASH_REMATCH[1]} slot=${BASH_REMATCH[2]}
            if [[ $phase == render ]]; then printf '%s' "$literal"; fi
            if [[ $format == policy ]]; then
                if [[ ${full_dir:-} == "${source_dir[$name]}" && ( $name == identity-realm.json || $name == mail-seed.json ) ]]; then
                    # The shared file may use only public actor fields that the
                    # original scoped producer used in that same input. Neither
                    # legal text nor any new marker is a roster field.
                    case $slot in planka-terms|qbt-legal|*roster|qbt-fixture) die 'foreign combined roster field';; esac
                    local found=no profile
                    for profile in "${full_profiles[@]}"; do
                        if grep -Fq -- "$token" "$bundle/site-$profile-templates/$name"; then found=yes; break; fi
                    done
                    [[ $found == yes ]] || die 'unbound combined roster field'
                else case $slot in
                    owner-login|owner-email) ;;
                    wiki-member-a|wiki-member-b|wiki-nonmember) [[ ${source_dir[$name]} == "$bundle/site-wiki-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign roster binding';;
                    ntfy-subscriber|ntfy-visitor) [[ ${source_dir[$name]} == "$bundle/site-ntfy-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign ntfy roster binding';;
                    seafile-writer|office-writer|office-reader|office-outsider|files-phone-writer|files-phone-reader|files-phone-outsider)
                        [[ ( $name == seafile-users.json || $name == seafile-oidc.json ) && ${source_dir[$name]} == "$bundle/site-seafile-oidc-templates" && $("$policy_helper" value "$site" disjoint-files-actors) == enrolled ]] || die 'foreign disjoint Files binding';;
                    seafile-reader|seafile-outsider) [[ ${source_dir[$name]} == "$bundle/site-seafile-templates" && ( $name == identity-realm.json || $name == mail-seed.json || $name == seafile-users.json ) || ( ${source_dir[$name]} == "$bundle/site-seafile-native-templates" && $name == seafile-users.json ) || ( ${source_dir[$name]} == "$bundle/site-seafile-oidc-templates" && ( $name == identity-realm.json || $name == mail-seed.json || $name == seafile-users.json || $name == seafile-oidc.json ) ) ]] || die 'foreign Seafile roster binding';;
                    mas-member-a|mas-member-b|mas-nonmember)
                        [[ ${source_dir[$name]} == "$bundle/site-mas-templates" && ( $name == identity-realm.json || $name == mail-seed.json || ( $name == mas.yaml && $slot != mas-nonmember ) ) ]] || die 'foreign MAS roster binding';;
                    chat-phone-member-a|chat-phone-member-b|chat-phone-nonmember|call-web-member-a|call-web-member-b|call-web-nonmember|call-phone-member-a|call-phone-member-b|call-phone-nonmember)
                        [[ $name == mas.yaml && ${source_dir[$name]} == "$bundle/site-element-templates" && $("$policy_helper" value "$site" disjoint-case-actors) == enrolled ]] || die 'foreign disjoint Matrix binding';;
                    element-member-a|element-member-b|element-nonmember)
                        [[ ${source_dir[$name]} == "$bundle/site-element-templates" && ( $name == identity-realm.json || $name == mail-seed.json || $name == mas.yaml ) ]] || die 'foreign Element roster binding';;
                    chore-lead)
                        [[ $name == donetick-circle-lead-signup.json && ${source_dir[$name]} == "$bundle/site-templates" && $("$policy_helper" value "$site" chore-circle-lead) == enrolled ]] || die 'foreign DoneTick circle lead binding';;
                    chore-assignee|chore-visitor) [[ ( ${source_dir[$name]} == "$bundle/site-chore-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ) || ( ( ${source_dir[$name]} == "$bundle/site-chore-templates" || ${source_dir[$name]} == "$bundle/site-chore-native-templates" ) && ( $slot:$name == chore-assignee:donetick-outsider-signup.json || $slot:$name == chore-visitor:donetick-app-nonmember-signup.json ) ) ]] || die 'foreign chore roster binding';;
                    sogo-oidc-visitor|sogo-oidc-excluded|sogo-oidc-reader) [[ ${source_dir[$name]} == "$bundle/site-sogo-sso-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign SOGo SSO binding';;
                    board-editor|board-viewer|board-outsider|board-excluded) [[ ${source_dir[$name]} == "$bundle/site-board-sso-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign board SSO binding';;
                    social-reader|social-visitor|social-excluded) [[ ${source_dir[$name]} == "$bundle/site-social-sso-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign social SSO binding';;
                    media-viewer|media-visitor|media-excluded) [[ ${source_dir[$name]} == "$bundle/site-media-sso-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign media SSO binding';;
                    home-resident|home-excluded) [[ ${source_dir[$name]} == "$bundle/site-home-sso-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign HA SSO binding';;
                    forgejo-fjowner|forgejo-fjcollab|forgejo-fjvisitor|forgejo-fjexcluded) [[ ${source_dir[$name]} == "$bundle/site-forgejo-sso-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign Forgejo SSO binding';;
                    finance-member|finance-peer|finance-excluded) [[ ( ${source_dir[$name]} == "$bundle/site-finance-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ) || ( $slot != finance-excluded && ${source_dir[$name]} == "$bundle/site-finance-native-templates" && $name == firefly-onboarding.env ) ]] || die 'foreign finance roster binding';;
                    erp-restricted) [[ ( ${source_dir[$name]} == "$bundle/site-erp-templates" && ( $name == identity-realm.json || $name == mail-seed.json || $name == erp-site-bootstrap.env ) ) || ( ${source_dir[$name]} == "$bundle/site-erp-native-templates" && $name == erp-site-bootstrap.env ) ]] || die 'foreign ERP roster binding';;
                    grafana-maintainer|grafana-viewer) [[ ( ${source_dir[$name]} == "$bundle/site-grafana-templates" || ${source_dir[$name]} == "$bundle/site-grafana-sso-templates" ) && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign Grafana roster binding';;
                    hub-alice|hub-bob|hub-outsider) [[ ${source_dir[$name]} == "$bundle/site-hub-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign Hub roster binding';;
                    prometheus-excluded) [[ ${source_dir[$name]} == "$bundle/site-prometheus-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign Prometheus roster binding';;
                    search-reader|search-excluded) [[ ${source_dir[$name]} == "$bundle/site-search-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign search roster binding';;
                    alertmanager-excluded) [[ ${source_dir[$name]} == "$bundle/site-alertmanager-templates" && ( $name == identity-realm.json || $name == mail-seed.json ) ]] || die 'foreign alertmanager roster binding';;
                    planka-terms) [[ $name == fixture-terms.md ]] || die 'terms may only be rendered as a standalone document';;
                    qbt-legal) [[ $name == qbittorrent-qbittorrent.conf ]] || die 'invalid notice binding';;
                    *) die "unknown policy marker in $name";;
                esac; fi
                if [[ $phase == collect ]]; then policy_refs[$slot]=1; else "$policy_helper" value "$site" "$slot"; fi
            elif [[ $format == qbt-pbkdf || $format == bcrypt ]]; then
                [[ $slot == qbt-native && ( $format:$name == qbt-pbkdf:qbittorrent-qbittorrent.conf || $format:$name == bcrypt:caddy.json ) ]] ||
                    [[ $format:$name:$slot == bcrypt:sogo-setup.sql:sogo-site-operator &&
                       ${source_dir[$name]} == "$bundle/site-operator-sso-templates" ]] ||
                    [[ $format:$name == bcrypt:sogo-setup.sql && ( ${source_dir[$name]} == "$bundle/site-sogo-templates" || ${source_dir[$name]} == "$bundle/site-sogo-sso-templates" ) &&
                        ( $slot == sogo-owner || $slot == sogo-outsider ) ]] ||
                    [[ $format:$name == bcrypt:sogo-setup.sql && ( ${source_dir[$name]} == "$bundle/site-localmail-templates" || ( ${source_dir[$name]} == "$bundle/site-sogo-sso-templates" && $("$policy_helper" value "$site" sogo-sso-roster) == delivery ) ) &&
                        ( $slot == localmail-alice || $slot == localmail-bob || $slot == localmail-outsider ) ]] ||
                    [[ $format:$name == bcrypt:sogo-setup.sql && ${source_dir[$name]} == "$bundle/site-sogo-sso-templates" &&
                        ( $slot == post-writer || $slot == post-reader || $slot == post-visitor ) && $("$policy_helper" value "$site" sogo-sso-roster) == shared ]] || die 'foreign native verifier binding'
                if [[ $phase == collect ]]; then register_slot "$slot"; register_slot "$slot-$format-salt"; else
                    { head -c 32 -- "$custody/slots/$slot"; head -c 16 -- "$custody/slots/$slot-$format-salt"; } | "$password_helper" "$format" || die 'native password derivation failed'
                fi
            elif [[ $format == vapid-* ]]; then
                [[ ( $name == mastodon.env || $name == mastodon-migrate.env ) && $slot == mastodon ]] || die "foreign VAPID binding in $name"
                if [[ $phase == collect ]]; then vapid_refs[$format]=1; else "$vapid_helper" "$site" "${format#vapid-}"; fi
            elif [[ $format == json-pem ]]; then
                [[ $name == mail-seed.json && ( $slot == mail-cert || $slot == mail-key ) ]] || die "forbidden PEM marker in $name"
                if [[ $phase == collect ]]; then
                    pem_refs[$slot]=1
                else
                    json_pem "${slot#mail-}" || die 'cannot escape mail PEM'
                fi
            elif [[ $phase == collect ]]; then
                register_slot "$slot"
            else
                emit_slot "$format" "$slot" || die "cannot encode slot $slot"
            fi
            text=${text#"$token"}
        done
        if [[ $phase == render ]]; then
            printf '%s' "$text"
            if [[ $nul == yes ]]; then printf '\0'; fi
        fi
        [[ $nul == yes ]] || break
    done < "${source_dir[$name]}/$name"
}

slot_hex() { od -An -v -tx1 -- "$1" | tr -d '[:space:]'; }
emit_slot() {
    local path=$custody/slots/$2 hex variant
    case $1 in
        hex) slot_hex "$path" ;;
        hex12|hex32) hex=$(slot_hex "$path"); printf '%s' "${hex:0:${1#hex}}" ;;
        b64) openssl base64 -A < "$path" | tr -d '=' ;;
        b64url) openssl base64 -A < "$path" | tr -d '=' | tr '+/' '-_' ;;
        uuid)
            hex=$(slot_hex "$path") || return 1
            [[ $hex =~ ^[a-f0-9]{64}$ ]] || return 1
            variant=$(( (16#${hex:16:1} & 3) | 8 ))
            printf '%s-%s-4%s-%x%s-%s' "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" "$variant" "${hex:17:3}" "${hex:20:12}"
            ;;
    esac
}

# Emit JSON string *contents*, not surrounding quotes. PEM text is ASCII.
json_pem() {
    local text nul i byte escape
    while :; do
        nul=no
        if IFS= read -r -d '' text; then nul=yes; elif [[ -z $text ]]; then break; fi
        [[ $text != *[$'\x80'-$'\xff']* ]] || die 'non-ASCII mail PEM'
        text=${text//\\/\\\\}; text=${text//\"/\\\"}
        for (( i=1; i<32; i++ )); do
            printf -v escape '\\u%04x' "$i"
            printf -v byte '\\%03o' "$i"; printf -v byte '%b' "$byte"
            text=${text//"$byte"/"$escape"}
        done
        printf '%s' "$text"
        if [[ $nul == yes ]]; then printf '%s' '\u0000'; else break; fi
    done < "$site/pki/mail/$1.pem"
}

for name in "${names[@]}"; do
    single_file "${source_dir[$name]}/$name" || die "missing or unsafe template: $name"
    walk_template "$name" collect
done
# Refuse missing policy or consent BEFORE claiming slots or publishing any inputs.
for field in "${!policy_refs[@]}"; do "$policy_helper" value "$site" "$field" >/dev/null; done
if [[ ${vapid_refs[vapid-private]+present} || ${vapid_refs[vapid-public]+present} ]]; then
    [[ ${vapid_refs[vapid-private]+present} && ${vapid_refs[vapid-public]+present} ]] || die 'incomplete VAPID binding'
    vapid_helper=$(dirname -- "$0")/site-vapid
    [[ -x $vapid_helper ]] || vapid_helper=$(dirname -- "$0")/site-vapid.sh
    if ! present "$custody" && present "$site/site-vapid"; then die 'VAPID custody without original render claim'; fi
fi
for pem in mail-cert mail-key; do
    [[ ${pem_refs[$pem]+present} ]] || continue
    private_dir "$site/pki" PKI; private_dir "$site/pki/mail" mail-PKI
    path=$site/pki/mail/${pem#mail-}.pem
    private_file "$path" 0:0 400 "$pem custody"
    [[ -s $path ]] || die "empty $pem custody"
    json_pem "${pem#mail-}" >/dev/null
done

# The directory is a durable claim, even if an attempt stops before it has
# generated any slots. Completion binds the recipe, templates, PEMs and every
# slot (including ones used only by retired bootstrap inputs).
fresh=no
if ! present "$custody"; then
    [[ $initialized == no ]] || die 'missing original render custody'
    for name in "${names[@]}"; do
        ! present "$inputs/$name" || die "refusing to replace or adopt existing input: $name"
    done
    mkdir -m 0700 -- "$custody"; sync -f "$site"
    mkdir -m 0700 -- "$custody/slots"; fresh=yes
    for slot in "${slot_names[@]}"; do
        (set -C; openssl rand 32 > "$custody/slots/$slot")
        chmod 0400 -- "$custody/slots/$slot"
    done
else
    private_dir "$custody" render-custody
    private_file "$custody/complete" 0:0 400 'render completion receipt'
    for path in "$custody/"*; do
        [[ $path == "$custody/complete" || $path == "$custody/slots" ]] || die 'unexpected entry in render custody'
    done
fi
if [[ ${vapid_refs[vapid-public]+present} ]]; then
    # An existing render claim owns the original VAPID key even if preparation has
    # not yet reached site-id (e.g. still waiting for independent site inputs).
    if [[ $fresh == yes ]]; then "$vapid_helper" "$site" init no; else "$vapid_helper" "$site" init yes; fi
fi
private_dir "$custody/slots" render-slots
for path in "$custody/slots/"*; do
    slot=${path##*/}
    [[ $slot =~ ^$slot_pattern$ && ${slots[$slot]+present} ]] || die 'unexpected slot in render custody'
done
declare -A slot_digests seen_digests
for slot in "${slot_names[@]}"; do
    path=$custody/slots/$slot
    private_file "$path" 0:0 400 "slot $slot"
    [[ $(stat -c '%s' -- "$path") == 32 ]] || die "invalid size for slot $slot"
    digest=$(sha256sum < "$path"); digest=${digest%% *}
    [[ ! ${seen_digests[$digest]+present} ]] || die 'duplicate slot values in render custody'
    seen_digests[$digest]=1; slot_digests[$slot]=$digest
done

# Hash only via stdin (no filenames in the digest, so a whole-site restore can
# move). The outer digest covers an ordered list of fixed-size inner digests.
receipt() {
    printf 'p0-site-render-v1\n'
    {
        sha256sum < "$plan"
        if [[ -n ${policy_refs[*]-} ]]; then sha256sum < "$site/commission.policy"; fi
        for name in "${names[@]}"; do sha256sum < "${source_dir[$name]}/$name"; done
        for slot in "${slot_names[@]}"; do printf '%s  -\n' "${slot_digests[$slot]}"; done
        if [[ ${vapid_refs[vapid-public]+present} ]]; then "$vapid_helper" "$site" public | sha256sum; fi
        for pem in mail-cert mail-key; do
            if [[ ${pem_refs[$pem]+present} ]]; then sha256sum < "$site/pki/mail/${pem#mail-}.pem"; fi
        done
    } | sha256sum
}
expected=$(receipt)
if [[ $fresh == no ]]; then
    printf '%s\n' "$expected" | cmp -s -- "$custody/complete" - || die 'render recipe or custody differs from original'
fi

tmp=
trap 'if [[ -n $tmp ]]; then rm -f -- "$tmp"; fi' EXIT
for name in "${names[@]}"; do
    path=$inputs/$name
    if [[ $fresh == yes ]]; then
        tmp=$(mktemp -- "$custody/.output.XXXXXXXX")
        walk_template "$name" render > "$tmp"
        chmod "${modes[$name]}" -- "$tmp"; chown -- "${owners[$name]}" "$tmp"
        # Publish only complete files, with final metadata, and never clobber.
        ln -T -- "$tmp" "$path"; rm -- "$tmp"; tmp=
    elif [[ $initialized == yes && ${purposes[$name]} == BOOTSTRAP ]] && ! present "$path"; then
        "$(dirname -- "$0")/retired-bootstrap" "$site" "$bundle" "$name" "${readers[$name]}"
        continue  # Never recreate completed one-shot inputs.
    fi
    private_file "$path" "${owners[$name]}" "${modes[$name]}" "input $name"
    walk_template "$name" render | cmp -s -- "$path" - || die "input differs from expected bytes: $name"
done
if [[ $fresh == yes ]]; then
    sync -f "$inputs"; sync -f "$custody"
    (set -C; printf '%s\n' "$expected" > "$custody/complete")
    chmod 0400 -- "$custody/complete"; sync -f "$custody"
fi

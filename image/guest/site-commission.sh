#!/bin/bash
# Site-local, nonsecret operator choices. No arbitrary config, scripts, passwords or generated grants.
# enroll SITE reads a P0-COMMISSION-V1 record on stdin; verify/value never create anything.
set +ax
set -euo pipefail
umask 077
export LC_ALL=C
fail() { printf 'p0-commission: %s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 && $# -ge 2 ]] || fail 'expected root: enroll|verify SITE, or value SITE FIELD'
case $1:$# in enroll:2|enroll:3|verify:2|value:3) ;; *) fail 'invalid arguments';; esac
site=$(realpath -e -- "$2") || fail 'missing site'
[[ $site == "$(realpath -es -- "$2")" && -d $site && $(stat -c '%u:%g' -- "$site") == 0:0 ]] || fail 'unsafe site root'
mode=$(stat -c %a -- "$site"); (( (8#$mode & 0022) == 0 )) || fail 'writable site root'
inputs=$site/inputs
[[ -d $inputs && ! -L $inputs && $(stat -c '%u:%g:%a' -- "$inputs") == 0:0:700 ]] || fail 'unsafe inputs directory'
policy=$site/commission.policy; claim=$inputs/.commission.sha256
exists() { [[ -e $1 || -L $1 ]]; }
file() { [[ -f $1 && ! -L $1 && $(stat -c '%u:%g:%a:%h' -- "$1") == 0:0:400:1 ]]; }
declare -A people
validate() {
    local line1 line2 line3 line4 size
    size=$(stat -c %s -- "$1"); (( size > 0 && size <= 49152 )) || fail 'invalid policy length'
    if IFS= read -r -d '' _ < "$1"; then fail 'NUL in policy'; fi
    {
        IFS= read -r line1 && IFS= read -r line2 && IFS= read -r line3 && IFS= read -r line4
    } < "$1" || fail 'truncated policy'
    [[ ( $line1 == P0-COMMISSION-V1 || $line1 == P0-COMMISSION-V2 || $line1 == P0-COMMISSION-V3 || $line1 == P0-COMMISSION-V4 || $line1 == P0-COMMISSION-NTFY1 || $line1 == P0-COMMISSION-ALERTMANAGER1 || $line1 == P0-COMMISSION-FORGEJO1 || $line1 == P0-COMMISSION-SOGO1 || $line1 == P0-COMMISSION-PROMETHEUS-V1 || $line1 == P0-COMMISSION-MAS1 || $line1 == P0-COMMISSION-ELEMENT1 || $line1 == P0-COMMISSION-HUB1 || $line1 == P0-COMMISSION-GRAFANA1 || $line1 == P0-COMMISSION-QBITTORRENT1 || $line1 == P0-COMMISSION-ERP1 ) && $line2 == owner-login=* && $line3 == owner-email=* ]] || fail 'invalid policy fields'
    login=${line2#owner-login=}; email=${line3#owner-email=}
    # Common safe alphabet for JSON, Ruby, INI, PHP, YAML, email localparts, and native login IDs.
    [[ $login =~ ^[a-z][a-z0-9]{2,23}$ ]] || fail 'owner login must be 3..24 lowercase ASCII letters/digits, starting with a letter'
    case $login in admin|administrator|root|guest|system|default|support|rssobserver|true|false|null|yes|off) fail 'reserved owner login';; esac
    [[ ${#email} -le 128 && $email =~ ^[a-z][a-z0-9]*([.-][a-z0-9]+)*@[a-z0-9]+(-[a-z0-9]+)*(\.[a-z0-9]+(-[a-z0-9]+)*)+$ ]] || fail 'invalid owner email address'
    case $line4 in qbittorrent=accept-notice) legal=true;; qbittorrent=not-accepted) legal=false;; *) fail 'invalid qBittorrent notice decision';; esac
    # An opt-in is a versioned field, never inferred from an address or notice text.
    terms_start=5; owner_mail=off; wiki_roster=off; seafile_roster=off; ntfy_roster=off; alertmanager_roster=off
    forgejo_roster=off; sogo_roster=off; prometheus_roster=off; mas_roster=off; element_roster=off; hub_roster=off; grafana_roster=off; qbt_fixture=off; erp_roster=off
    if [[ $line1 == P0-COMMISSION-SOGO1 ]]; then
        [[ $(awk 'NR==5{print;exit}' "$1") == sogo=private-drafts && $login != groupwriter && $login != groupvisitor &&
            $email != groupwriter@p0.home.arpa && $email != groupvisitor@p0.home.arpa ]] || fail 'invalid SOGo disposable people choice'
        if tail -n +6 -- "$1" | grep -aE '^(P0-COMMISSION-|[a-z][a-z0-9-]*=)' >/dev/null; then fail 'mixed SOGo commissioning fields'; fi
        sogo_roster=enrolled; terms_start=6
    elif [[ $line1 == P0-COMMISSION-FORGEJO1 ]]; then
        case $login in fjowner|fjcollab|fjvisitor) fail 'site owner overlaps Forgejo roster';; esac
        [[ $(awk 'NR==5{print;exit}' "$1") == forgejo-roster=owner-collaborator-nonmember ]] || fail 'missing Forgejo roster choice'
        [[ ! $(awk 'NR==6{print;exit}' "$1") =~ ^([A-Za-z0-9-]+=|P0-COMMISSION-) ]] || fail 'mixed Forgejo profile fields'
        forgejo_roster=enrolled; terms_start=6
    elif [[ $line1 != P0-COMMISSION-V1 ]]; then
        [[ $(awk 'NR==5 {print; exit}' "$1") == owner-mail=private-delivery && $email == "$login@p0.invalid" && $login != p0verify ]] || fail 'invalid local owner mailbox choice'
        terms_start=6; owner_mail=private-delivery
    fi
    if [[ $line1 == P0-COMMISSION-QBITTORRENT1 ]]; then
        [[ $login == labowner && $(awk 'NR==6 {print;exit}' "$1") == qbt-fixture=temporary-private-original-v1 ]] || fail 'invalid disposable transfer choice'
        if tail -n +7 -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)' >/dev/null; then fail 'mixed qBittorrent commissioning fields'; fi
        qbt_fixture=temporary-private-original-v1; terms_start=7
    fi
    if [[ $line1 == P0-COMMISSION-HUB1 ]]; then
        case $login in alice|bob|outsider) fail 'site owner overlaps Hub roster';; esac
        [[ $(awk 'NR==6{print;exit}' "$1") == hub-roster=disposable-fixed-two-plus-unallocated ]] || fail 'missing Hub roster choice'
        if tail -n +7 -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)' >/dev/null; then fail 'mixed Hub policy fields'; fi
        hub_roster=enrolled; terms_start=7
    fi
    if [[ $line1 == P0-COMMISSION-PROMETHEUS-V1 ]]; then
        [[ $login == labowner ]] || fail 'invalid disposable metrics owner'
        if tail -n +6 -- "$1" | grep -aE '^(P0-COMMISSION-|[a-z][a-z0-9-]*=)' >/dev/null; then fail 'mixed Prometheus commissioning fields'; fi
        prometheus_roster=enrolled
    fi
    if [[ $line1 == P0-COMMISSION-V3 || $line1 == P0-COMMISSION-V4 || $line1 == P0-COMMISSION-NTFY1 || $line1 == P0-COMMISSION-ALERTMANAGER1 || $line1 == P0-COMMISSION-MAS1 || $line1 == P0-COMMISSION-ELEMENT1 || $line1 == P0-COMMISSION-GRAFANA1 || $line1 == P0-COMMISSION-ERP1 ]]; then
        local field value line kind; local -A seen=(["$login"]=1); local -a roles
        if [[ $line1 == P0-COMMISSION-V3 ]]; then kind=wiki; roles=(member-a member-b nonmember); wiki_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-NTFY1 ]]; then kind=ntfy; roles=(subscriber visitor); ntfy_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-ALERTMANAGER1 ]]; then kind=alertmanager; roles=(excluded); alertmanager_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-MAS1 ]]; then kind=mas; roles=(member-a member-b nonmember); mas_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-ELEMENT1 ]]; then kind=element; roles=(member-a member-b nonmember); element_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-GRAFANA1 ]]; then kind=grafana; roles=(maintainer viewer); grafana_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-ERP1 ]]; then
            [[ $login == labowner ]] || fail 'invalid disposable ERP owner'
            kind=erp; roles=(restricted); erp_roster=enrolled
        else kind=seafile; roles=(reader outsider); seafile_roster=enrolled; fi
        for field in "${roles[@]}"; do
            line=$(awk -v n="$terms_start" 'NR==n{print;exit}' "$1"); value=${line#*=}
            [[ $line == "$kind-$field=$value" && $value =~ ^[a-z][a-z0-9]{2,23}$ && ! ${seen[$value]+yes} ]] || fail "invalid or duplicate $kind principal"
            case $value in admin|administrator|root|guest|system|default|support|rssobserver|true|false|null|yes|off|p0verify) fail "reserved $kind principal";; esac
            seen[$value]=1; people[$kind-$field]=$value; ((++terms_start))
        done
    fi
    if [[ $mas_roster == enrolled || $element_roster == enrolled ]] && tail -n +"$terms_start" -- "$1" | grep -aE '^(P0-COMMISSION-|[a-z][a-z0-9-]*=)' >/dev/null; then fail 'mixed Matrix policy fields'; fi
    if [[ $erp_roster == enrolled ]] && tail -n +"$terms_start" -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z0-9-]+=)' >/dev/null; then fail 'mixed ERP commissioning fields'; fi
    if [[ $grafana_roster == enrolled ]] && tail -n +"$terms_start" -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)' >/dev/null; then fail 'mixed Grafana policy fields'; fi
    if [[ $alertmanager_roster == enrolled ]] && tail -n +"$terms_start" -- "$1" | grep -aE '^(P0-COMMISSION-|[a-z]+-(roster|member-a|member-b|nonmember|reader|outsider|excluded)=)' >/dev/null; then fail 'mixed roster fields'; fi
    tail -n +"$terms_start" -- "$1" | iconv -f UTF-8 -t UTF-8 >/dev/null || fail 'terms must be UTF-8 text'
    if tail -n +"$terms_start" -- "$1" | grep -aE '[[:cntrl:]<>]' >/dev/null; then fail 'terms must be plain text, without control characters or HTML tags'; fi
    tail -n +"$terms_start" -- "$1" | grep -aE '[^[:space:]]' >/dev/null || fail 'missing Planka terms text'
}
has_site_history() {
    local marker
    for marker in "$site/site-id" "$site/.site-id.sha256" "$site/oci-canonical" "$site/kopia-staging" "$site/site-render" "$site/site-vapid" "$site/pki" "$site/initializers" "$inputs/.pki-started"; do
        if exists "$marker"; then return 0; fi
    done
    if exists "$site/volumes"; then
        [[ -d $site/volumes && ! -L $site/volumes ]] || return 0
        # Empty volume mountpoints precede commissioning; payload does not.
        marker=$(find "$site/volumes" -mindepth 1 -maxdepth 1 ! -type d -print -quit) || return 0
        [[ -z $marker ]] || return 0
        marker=$(find "$site/volumes" -mindepth 2 -maxdepth 2 -print -quit) || return 0
        [[ -z $marker ]] || return 0
    fi
    return 1
}
verify() {
    if ! exists "$claim" && ! exists "$policy" && ! has_site_history; then
        fail 'site is unclaimed: provide the local owner, Planka notice and qBittorrent decision with p0-commission-v1 or site-commission enroll'
    fi
    if ! file "$claim" || ! file "$policy"; then fail 'original site commissioning record is missing or unsafe; restore it, do not re-enroll'; fi
    validate "$policy"; sha256sum < "$policy" | cmp -s -- "$claim" - || fail 'site commissioning record differs from original'
}
if [[ $1 == enroll ]]; then
    exec {lock}<"$inputs"; flock -x "$lock"
    tmp=$(mktemp -- "$site/.commission.XXXXXXXX"); stamp=$(mktemp -- "$inputs/.commission-hash.XXXXXXXX")
    trap 'rm -f -- "$tmp" "$stamp"' EXIT
    head -c 49153 > "$tmp"; validate "$tmp"
    requirements=${3:-/usr/share/p0/site-policy.list}
    [[ -f $requirements && ! -L $requirements ]] || fail 'missing commissioning requirements from release'
    if grep -Fxq qbt-private-peer "$requirements"; then
        [[ $qbt_fixture == temporary-private-original-v1 ]] || fail 'disposable transfer image requires fresh QBITTORRENT1 commissioning'
        grep -Fxq qbt-legal "$requirements" || fail 'disposable transfer image lacks the qBittorrent legal notice'
    elif [[ $qbt_fixture != off ]]; then
        fail 'release lacks the disposable qBittorrent peer profile'
    fi
    if grep -Fxq mas-roster "$requirements"; then
        [[ $mas_roster == enrolled ]] || fail 'disposable chat image requires fresh MAS enrollment'
    fi
    if [[ $mas_roster == enrolled ]]; then
        grep -Fxq mas-roster "$requirements" || fail 'release does not declare the disposable chat peer'
        templates=$(dirname -- "$requirements")/site-mas-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release has no disposable MAS roster'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json mas.yaml; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete MAS roster templates'
        done
    fi
    if grep -Fxq element-roster "$requirements"; then
        [[ $element_roster == enrolled ]] || fail 'disposable Element image requires fresh Element enrollment'
    fi
    if [[ $element_roster == enrolled ]]; then
        grep -Fxq element-roster "$requirements" || fail 'release does not declare the disposable Element peer'
        templates=$(dirname -- "$requirements")/site-element-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release has no disposable Element roster'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json mas.yaml; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete Element roster templates'
        done
    fi
    if grep -Fxq erp-roster "$requirements"; then
        [[ $erp_roster == enrolled ]] || fail 'disposable ERP image requires fresh ERP1 commissioning'
        templates=$(dirname -- "$requirements")/site-erp-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks ERP roster templates'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json caddy.json erp-site-bootstrap.env; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete ERP roster templates'
        done
    elif [[ $erp_roster == enrolled ]]; then
        fail 'release lacks the disposable ERP roster profile'
    fi
    if [[ $grafana_roster == enrolled ]]; then
        templates=$(dirname -- "$requirements")/site-grafana-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks Grafana roster support'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json caddy.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete Grafana roster templates'
        done
    fi
    if [[ $hub_roster == enrolled ]]; then
        templates=$(dirname -- "$requirements")/site-hub-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks Hub roster support'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json caddy.json jupyterhub-hub-settings.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete Hub roster templates'
        done
    fi
    if [[ $prometheus_roster == enrolled ]]; then
        templates=$(dirname -- "$requirements")/site-prometheus-templates
        [[ -d $templates && ! -L $templates ]] || fail 'missing Prometheus roster'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete Prometheus roster'
        done
    fi
    if [[ $sogo_roster == enrolled ]]; then
        templates=$(dirname -- "$requirements")/site-sogo-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks SOGo roster'
        for name in mail-seed.json mail-users.json sogo-setup.sql sogo.conf; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete SOGo roster'
        done
    fi
    if [[ $forgejo_roster == enrolled ]]; then
        f=$(dirname -- "$requirements")/site-forgejo-templates/forgejo-migration.env
        [[ -f $f && ! -L $f && ! -L ${f%/*} ]] || fail 'release lacks the fresh Forgejo roster'
    fi
    if [[ $owner_mail != off && ! -d $(dirname -- "$requirements")/site-mail-templates ]]; then fail 'release does not provide private owner mail'; fi
    if [[ $wiki_roster == enrolled && ! -d $(dirname -- "$requirements")/site-wiki-templates ]]; then fail 'release does not provide the requested wiki roster'; fi
    if [[ $ntfy_roster == enrolled ]]; then
        templates=$(dirname -- "$requirements")/site-ntfy-templates
        [[ -d $templates && ! -L $templates && -x /usr/libexec/p0/ntfy-original ]] || fail 'release lacks complete ntfy original-state support'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json ntfy-config.yml caddy.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete ntfy roster templates'
        done
    fi
    if [[ $alertmanager_roster == enrolled ]]; then
        templates=$(dirname -- "$requirements")/site-alertmanager-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks Alertmanager roster'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete Alertmanager roster'
        done
    fi
    if [[ $seafile_roster == enrolled ]]; then
        templates=$(dirname -- "$requirements")/site-seafile-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release does not provide the requested Seafile roster'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json seafile-users.json caddy.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete Seafile roster templates'
        done
    fi
    if grep -Fxq qbt-legal "$requirements" && [[ $legal != true ]]; then fail 'selected qBittorrent requires the operator to accept its legal notice; site not commissioned'; fi
    if exists "$claim" || exists "$policy" || has_site_history; then
        verify; cmp -s -- "$policy" "$tmp" || fail 'refusing a different owner, notice or policy on an existing site'; exit 0
    fi
    sha256sum < "$tmp" > "$stamp"; chmod 0400 "$tmp" "$stamp"
    ln -T -- "$stamp" "$claim"; rm -- "$stamp"; sync -f "$inputs"
    ln -T -- "$tmp" "$policy"; rm -- "$tmp"; sync -f "$site"
    verify
else
    verify
    if [[ $1 == value ]]; then
        case $3 in
            owner-login) printf %s "$login";; owner-email) printf %s "$email";;
            forgejo-roster) printf %s "$forgejo_roster";;
            sogo-roster) printf %s "$sogo_roster";;
            mas-roster) printf %s "$mas_roster";;
            mas-member-a|mas-member-b|mas-nonmember) [[ $mas_roster == enrolled ]] || fail 'no MAS roster'; printf %s "${people[$3]}";;
            element-roster) printf %s "$element_roster";;
            element-member-a|element-member-b|element-nonmember) [[ $element_roster == enrolled ]] || fail 'no Element roster'; printf %s "${people[$3]}";;
            erp-roster) printf %s "$erp_roster";;
            erp-restricted) [[ $erp_roster == enrolled ]] || fail 'no ERP roster'; printf %s "${people[$3]}";;
            grafana-roster) printf %s "$grafana_roster";;
            grafana-maintainer|grafana-viewer) [[ $grafana_roster == enrolled ]] || fail 'no Grafana roster'; printf %s "${people[$3]}";;
            hub-roster) printf %s "$hub_roster";;
            hub-alice|hub-bob|hub-outsider) [[ $hub_roster == enrolled ]] || fail 'no Hub roster'; printf %s "${3#hub-}";;
            prometheus-roster) printf %s "$prometheus_roster";;
            prometheus-excluded) [[ $prometheus_roster == enrolled ]] || fail 'no Prometheus roster'; printf %s metricsvisitor;;
            sogo-owner|sogo-outsider) [[ $sogo_roster == enrolled ]] || fail 'no SOGo roster';
                if [[ $3 == sogo-owner ]]; then printf groupwriter; else printf groupvisitor; fi;;
            wiki-roster) printf %s "$wiki_roster";;
            wiki-member-a|wiki-member-b|wiki-nonmember) [[ $wiki_roster == enrolled ]] || fail 'no wiki roster'; printf %s "${people[$3]}";;
            ntfy-roster) printf %s "$ntfy_roster";;
            ntfy-subscriber|ntfy-visitor) [[ $ntfy_roster == enrolled ]] || fail 'no ntfy roster'; printf %s "${people[$3]}";;
            seafile-roster) printf %s "$seafile_roster";;
            seafile-reader|seafile-outsider) [[ $seafile_roster == enrolled ]] || fail 'no Seafile roster'; printf %s "${people[$3]}";;
            alertmanager-roster) printf %s "$alertmanager_roster";;
            alertmanager-excluded) [[ $alertmanager_roster == enrolled ]] || fail 'no Alertmanager roster'; printf %s "${people[$3]}";;
            owner-mail) printf %s "$owner_mail";;
            planka-terms) tail -n +"$terms_start" -- "$policy";;
            qbt-fixture) printf %s "$qbt_fixture";;
            qbt-legal) [[ $legal == true ]] || fail 'qBittorrent notice not accepted by site operator'; printf true;;
            *) fail 'unknown policy field';;
        esac
    fi
fi

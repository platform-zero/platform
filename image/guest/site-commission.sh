#!/bin/bash
# Site-local, nonsecret operator choices. No arbitrary config, scripts, passwords or generated grants.
# enroll SITE reads a local commissioning record on stdin; verify/value/profile never create anything.
set +ax
set -euo pipefail
umask 077
export LC_ALL=C
fail() { printf 'p0-commission: %s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 && $# -ge 2 ]] || fail 'expected a root commissioning command'
case $1:$# in enroll:2|enroll:3|verify:2|value:3|profile:3) ;; *) fail 'invalid arguments';; esac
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
    # Share V2's local mailbox grammar only. The persisted header is never
    # normalized, and only OWNER1 can select the operator template set.
    if [[ $line1 == P0-COMMISSION-OWNER1 ]]; then
        [[ $line2 =~ ^owner-login=[a-z][a-z0-9]{3,19}$ && $line2 != owner-login=labowner && $line2 != owner-login=groupoperator ]] || fail 'invalid operator login'
        tail -n +6 -- "$1" | python3 -IB -c '
import sys
raw=sys.stdin.buffer.read(2049)
text=raw.decode("utf-8").strip()
if len(raw)>2048 or not text or text=="Disposable browser test site." or "\ufffd" in text: sys.exit(1)
' || fail 'invalid operator notice'
        if tail -n +6 -- "$1" | grep -aE '^([A-Za-z0-9-]+=|P0-COMMISSION-)' >/dev/null; then fail 'mixed owner policy fields'; fi
        line1=P0-COMMISSION-V2
    fi
    workplace=off
    if [[ $line1 == P0-COMMISSION-WORKPLACE1 ]]; then
        cmp -s "$1" <(printf '%s\n' P0-COMMISSION-WORKPLACE1 owner-login=labowner owner-email=labowner@p0.invalid \
            qbittorrent=not-accepted owner-mail=private-delivery workplace=native-clients-v1 'Disposable browser test site.') ||
            fail 'invalid disposable workplace policy'
        workplace=enrolled; line1=P0-COMMISSION-V2
    fi
    lane_review=off
    if [[ $line1 == P0-COMMISSION-LANEREVIEW1 ]]; then
        cmp -s "$1" <(printf '%s\n' P0-COMMISSION-LANEREVIEW1 owner-login=labowner owner-email=labowner@p0.invalid \
            qbittorrent=not-accepted owner-mail=private-delivery lane-review=element-forgejo-v1 'Disposable browser test site.') ||
            fail 'invalid disposable lane review policy'
        lane_review=enrolled; line1=P0-COMMISSION-V2
    fi
    openbao=off
    if [[ $line1 =~ ^P0-COMMISSION-(V2|FULLSSO13)-BAO-(HUMAN|PARITY)1$ ]]; then
        line1=P0-COMMISSION-${BASH_REMATCH[1]}; openbao=${BASH_REMATCH[2],,}
    fi
    [[ ( $line1 == P0-COMMISSION-FULLSSO1 || $line1 == P0-COMMISSION-FULLSSO2 || $line1 == P0-COMMISSION-FULLSSO3 || $line1 == P0-COMMISSION-FULLSSO4 || $line1 == P0-COMMISSION-FULLSSO5 || $line1 == P0-COMMISSION-FULLSSO6 || $line1 == P0-COMMISSION-FULLSSO7 || $line1 == P0-COMMISSION-FULLSSO8 || $line1 == P0-COMMISSION-FULLSSO9 || $line1 == P0-COMMISSION-FULLSSO10 || $line1 == P0-COMMISSION-FULLSSO11 || $line1 == P0-COMMISSION-FULLSSO12 || $line1 == P0-COMMISSION-FULLSSO13 || $line1 == P0-COMMISSION-V1 || $line1 == P0-COMMISSION-V2 || $line1 == P0-COMMISSION-V3 || $line1 == P0-COMMISSION-V4 || $line1 == P0-COMMISSION-SEAFILENATIVE1 || $line1 == P0-COMMISSION-NTFY1 || $line1 == P0-COMMISSION-SEARCH1 || $line1 == P0-COMMISSION-ALERTMANAGER1 || $line1 == P0-COMMISSION-FORGEJO1 || $line1 == P0-COMMISSION-FORGEJOSSO1 || $line1 == P0-COMMISSION-HOMESSO1 || $line1 == P0-COMMISSION-MEDIASSO1 || $line1 == P0-COMMISSION-WIKINATIVE1 || $line1 == P0-COMMISSION-PLANKASSO1 || $line1 == P0-COMMISSION-SOCIALSSO1 || $line1 == P0-COMMISSION-SOGO1 || $line1 == P0-COMMISSION-SOGOSSO1 || $line1 == P0-COMMISSION-LOCALMAIL1 || $line1 == P0-COMMISSION-PROMETHEUS-V1 || $line1 == P0-COMMISSION-MAS1 || $line1 == P0-COMMISSION-ELEMENT1 || $line1 == P0-COMMISSION-HUB1 || $line1 == P0-COMMISSION-HUBNATIVE1 || $line1 == P0-COMMISSION-HUBSSO1 || $line1 == P0-COMMISSION-GRAFANA1 || $line1 == P0-COMMISSION-GRAFANANATIVE1 || $line1 == P0-COMMISSION-GRAFANASSO1 || $line1 == P0-COMMISSION-QBITTORRENT1 || $line1 == P0-COMMISSION-ERP1 || $line1 == P0-COMMISSION-FINANCE1 || $line1 == P0-COMMISSION-CHORE1 || $line1 == P0-COMMISSION-CHORENATIVE1 || $line1 == P0-COMMISSION-ERPNATIVE1 || $line1 == P0-COMMISSION-FINANCENATIVE1 || $line1 == P0-COMMISSION-FINANCESSO1 ) && $line2 == owner-login=* && $line3 == owner-email=* ]] || fail 'invalid policy fields'
    login=${line2#owner-login=}; email=${line3#owner-email=}
    # Common safe alphabet for JSON, Ruby, INI, PHP, YAML, email localparts, and native login IDs.
    [[ $login =~ ^[a-z][a-z0-9]{2,23}$ ]] || fail 'owner login must be 3..24 lowercase ASCII letters/digits, starting with a letter'
    case $login in admin|administrator|root|guest|system|default|support|rssobserver|true|false|null|yes|off) fail 'reserved owner login';; esac
    [[ ${#email} -le 128 && $email =~ ^[a-z][a-z0-9]*([.-][a-z0-9]+)*@[a-z0-9]+(-[a-z0-9]+)*(\.[a-z0-9]+(-[a-z0-9]+)*)+$ ]] || fail 'invalid owner email address'
    case $line4 in qbittorrent=accept-notice) legal=true;; qbittorrent=not-accepted) legal=false;; *) fail 'invalid qBittorrent notice decision';; esac
    # An opt-in is a versioned field, never inferred from an address or notice text.
    terms_start=5; owner_mail=off; wiki_roster=off; seafile_roster=off; ntfy_roster=off; alertmanager_roster=off; search_roster=off; finance_roster=off; chore_roster=off
    hub_native=off; board_sso=off; social_sso=off; media_sso=off; home_sso=off; forgejo_sso=off; forgejo_roster=off; sogo_roster=off; sogo_sso=off; prometheus_roster=off; mas_roster=off; element_roster=off; hub_roster=off; grafana_roster=off; qbt_fixture=off; erp_roster=off
    localmail=off; wiki_native=off; full_stack=off; disjoint_cases=off; disjoint_files=off; disjoint_social=off; disjoint_importer=off; disjoint_operators=off; board_lead=off; desk_writer=off; chore_lead=off; home_cases=off; terminal_qbt=off; media_cases=off
    if [[ $line1 == P0-COMMISSION-WIKINATIVE1 ]]; then
        [[ $(awk 'NR==5{print;exit}' "$1") == wiki-native-roster=two-members-plus-visitor ]] || fail 'invalid native wiki roster'
        case $login in handbookalice|handbookbob|handbookvisitor) fail 'owner overlaps native wiki';; esac
        if tail -n +6 -- "$1" | grep -aE '^(P0-COMMISSION-|[a-z][a-z0-9-]*=)' >/dev/null; then fail 'mixed native wiki fields'; fi
        wiki_native=enrolled; terms_start=6
    elif [[ $line1 == P0-COMMISSION-LOCALMAIL1 ]]; then
        [[ $(awk 'NR==5{print;exit}' "$1") == sogo=local-delivery ]] || fail 'missing local delivery choice'
        case $login in alice|bob|outsider) fail 'site owner overlaps mail roster';; esac
        case $email in alice@p0.home.arpa|bob@p0.home.arpa|outsider@p0.home.arpa) fail 'site address overlaps mail roster';; esac
        if tail -n +6 -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z0-9-]+=)' >/dev/null; then fail 'mixed local mail fields'; fi
        localmail=enrolled; terms_start=6
    elif [[ $line1 == P0-COMMISSION-SOGO1 ]]; then
        [[ $(awk 'NR==5{print;exit}' "$1") == sogo=private-drafts && $login != groupwriter && $login != groupvisitor &&
            $email != groupwriter@p0.home.arpa && $email != groupvisitor@p0.home.arpa ]] || fail 'invalid SOGo disposable people choice'
        if tail -n +6 -- "$1" | grep -aE '^(P0-COMMISSION-|[a-z][a-z0-9-]*=)' >/dev/null; then fail 'mixed SOGo commissioning fields'; fi
        sogo_roster=enrolled; terms_start=6
    elif [[ $line1 == P0-COMMISSION-HUBNATIVE1 ]]; then
        case $login in alice|bob|outsider) fail 'site owner overlaps Hub roster';; esac
        [[ $(awk 'NR==5{print;exit}' "$1") == hub-roster=disposable-fixed-two-plus-unallocated ]] || fail 'missing native Hub roster choice'
        if tail -n +6 -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)' >/dev/null; then fail 'mixed native Hub fields'; fi
        hub_native=enrolled; hub_roster=enrolled; terms_start=6
    elif [[ $line1 == P0-COMMISSION-FORGEJO1 ]]; then
        case $login in fjowner|fjcollab|fjvisitor) fail 'site owner overlaps Forgejo roster';; esac
        [[ $(awk 'NR==5{print;exit}' "$1") == forgejo-roster=owner-collaborator-nonmember ]] || fail 'missing Forgejo roster choice'
        [[ ! $(awk 'NR==6{print;exit}' "$1") =~ ^([A-Za-z0-9-]+=|P0-COMMISSION-) ]] || fail 'mixed Forgejo profile fields'
        forgejo_roster=enrolled; terms_start=6
    elif [[ $line1 != P0-COMMISSION-V1 && $line1 != P0-COMMISSION-SEAFILENATIVE1 && $line1 != P0-COMMISSION-CHORENATIVE1 && $line1 != P0-COMMISSION-ERPNATIVE1 && $line1 != P0-COMMISSION-FINANCENATIVE1 && $line1 != P0-COMMISSION-GRAFANANATIVE1 ]]; then
        [[ $(awk 'NR==5 {print; exit}' "$1") == owner-mail=private-delivery && $email == "$login@p0.invalid" && $login != p0verify ]] || fail 'invalid local owner mailbox choice'
        terms_start=6; owner_mail=private-delivery
    fi
    if [[ $workplace == enrolled ]]; then
        terms_start=7; element_roster=enrolled; forgejo_sso=enrolled; home_sso=enrolled; social_sso=enrolled
        board_sso=enrolled; media_sso=enrolled; hub_roster=enrolled; wiki_roster=enrolled; seafile_roster=enrolled
        grafana_roster=enrolled; finance_roster=enrolled; chore_roster=enrolled; search_roster=enrolled; localmail=enrolled
        people=([element-member-a]=chatalice [element-member-b]=chatbob [element-nonmember]=chatvisitor
            [wiki-member-a]=handbookalice [wiki-member-b]=handbookbob [wiki-nonmember]=handbookvisitor
            [seafile-reader]=filesreader [seafile-outsider]=filesoutsider [finance-member]=ledgerwriter [finance-peer]=ledgerpeer
            [grafana-maintainer]=dashmaint [grafana-viewer]=dashviewer [chore-assignee]=taskdoer [chore-visitor]=taskvisitor
            [search-reader]=searchreader [search-excluded]=searchvisitor)
    fi
    if [[ $lane_review == enrolled ]]; then
        element_roster=enrolled; forgejo_sso=enrolled; terms_start=7
        people=([element-member-a]=chatalice [element-member-b]=chatbob [element-nonmember]=chatvisitor)
    fi
    if [[ $openbao != off && $line1 == P0-COMMISSION-V2 ]]; then
        [[ $login == labowner && $legal == false ]] && cmp -s <(tail -n +6 -- "$1") <(printf '%s\n' 'Disposable browser test site.') || fail 'invalid disposable Bao policy'
    fi
    if [[ $line1 == P0-COMMISSION-FULLSSO[123456789] || $line1 == P0-COMMISSION-FULLSSO1[0123] ]]; then
        # Fixed qualification profile; notice text and approval do not enable a peer.
        [[ $login == labowner && $email == labowner@p0.invalid && $owner_mail == private-delivery && $legal == true ]] || fail 'invalid full-stack SSO operator decision'
        local full_line='full-stack=private-sso-drafts-no-peers-v1'
        if [[ $line1 == P0-COMMISSION-FULLSSO2 ]]; then full_line='full-stack=private-sso-disjoint-local-mail-no-peers-v2'; fi
        if [[ $line1 == P0-COMMISSION-FULLSSO3 ]]; then full_line='full-stack=private-sso-case-actors-local-mail-no-peers-v3'; disjoint_cases=enrolled; fi
        if [[ $line1 == P0-COMMISSION-FULLSSO4 ]]; then full_line='full-stack=private-sso-files-case-actors-local-mail-no-peers-v4'; disjoint_cases=enrolled; disjoint_files=enrolled; fi
        if [[ $line1 == P0-COMMISSION-FULLSSO5 ]]; then full_line='full-stack=private-sso-social-case-actors-local-mail-no-peers-v5'; disjoint_cases=enrolled; disjoint_files=enrolled; disjoint_social=enrolled; fi
        if [[ $line1 == P0-COMMISSION-FULLSSO9 || $line1 == P0-COMMISSION-FULLSSO1[0123] ]]; then
            full_line='full-stack=private-sso-desk-customer-writer-local-mail-no-peers-v9'; disjoint_cases=enrolled; disjoint_files=enrolled; disjoint_social=enrolled; disjoint_importer=enrolled; disjoint_operators=enrolled; board_lead=enrolled; desk_writer=enrolled
            if [[ $line1 == P0-COMMISSION-FULLSSO1[0123] ]]; then full_line='full-stack=private-sso-chore-circle-lead-local-mail-no-peers-v10'; chore_lead=enrolled; fi
            if [[ $line1 == P0-COMMISSION-FULLSSO1[123] ]]; then full_line='full-stack=private-sso-home-case-actors-local-mail-no-peers-v11'; home_cases=enrolled; fi
            if [[ $line1 == P0-COMMISSION-FULLSSO1[23] ]]; then full_line='full-stack=private-sso-terminal-transfer-local-mail-no-peers-v12'; terminal_qbt=enrolled; fi
            if [[ $line1 == P0-COMMISSION-FULLSSO13 ]]; then full_line='full-stack=private-sso-media-case-actors-local-mail-no-peers-v13'; media_cases=enrolled; fi
        fi
        if [[ $line1 == P0-COMMISSION-FULLSSO8 ]]; then full_line='full-stack=private-sso-board-project-lead-local-mail-no-peers-v8'; disjoint_cases=enrolled; disjoint_files=enrolled; disjoint_social=enrolled; disjoint_importer=enrolled; disjoint_operators=enrolled; board_lead=enrolled; fi
        if [[ $line1 == P0-COMMISSION-FULLSSO7 ]]; then full_line='full-stack=private-sso-operator-case-actors-local-mail-no-peers-v7'; disjoint_cases=enrolled; disjoint_files=enrolled; disjoint_social=enrolled; disjoint_importer=enrolled; disjoint_operators=enrolled; fi
        if [[ $line1 == P0-COMMISSION-FULLSSO6 ]]; then full_line='full-stack=private-sso-importer-case-actors-local-mail-no-peers-v6'; disjoint_cases=enrolled; disjoint_files=enrolled; disjoint_social=enrolled; disjoint_importer=enrolled; fi
        cmp -s <(tail -n +6 -- "$1") <(printf '%s\n' "$full_line" 'Disposable browser test site.') || fail 'invalid full-stack SSO profile or notice'
        full_stack=enrolled; terms_start=7
        hub_roster=enrolled; wiki_roster=enrolled; seafile_roster=enrolled; sogo_sso=enrolled
        if [[ $line1 != P0-COMMISSION-FULLSSO1 ]]; then sogo_sso=shared; fi
        element_roster=enrolled; grafana_roster=enrolled; erp_roster=enrolled; forgejo_sso=enrolled
        home_sso=enrolled; media_sso=enrolled; social_sso=enrolled; board_sso=enrolled
        finance_roster=enrolled; chore_roster=enrolled; search_roster=enrolled; prometheus_roster=enrolled
        people=([wiki-member-a]=handbookalice [wiki-member-b]=handbookbob [wiki-nonmember]=handbookvisitor
            [seafile-reader]=filesreader [seafile-outsider]=filesoutsider [element-member-a]=chatalice
            [element-member-b]=chatbob [element-nonmember]=chatvisitor [erp-restricted]=deskvisitor
            [grafana-maintainer]=dashmaint [grafana-viewer]=dashviewer [finance-member]=ledgerwriter
            [finance-peer]=ledgerpeer [finance-excluded]=ledgerdenied [chore-assignee]=taskdoer
            [chore-visitor]=taskvisitor [search-reader]=searchreader [search-excluded]=searchvisitor)
    fi
    if [[ $line1 == P0-COMMISSION-QBITTORRENT1 ]]; then
        [[ $login == labowner && $(awk 'NR==6 {print;exit}' "$1") == qbt-fixture=temporary-private-original-v1 ]] || fail 'invalid disposable transfer choice'
        if tail -n +7 -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)' >/dev/null; then fail 'mixed qBittorrent commissioning fields'; fi
        qbt_fixture=temporary-private-original-v1; terms_start=7
    fi
    if [[ $line1 == P0-COMMISSION-SOGOSSO1 ]]; then
        case $(awk 'NR==6{print;exit}' "$1") in
            sogo=private-drafts-oidc) sogo_sso=enrolled;;
            sogo=local-delivery-oidc) sogo_sso=delivery;;
            *) fail 'invalid SOGo SSO roster';;
        esac
        case $login in sogovisitor|sogoexcluded|sogoreader|groupwriter|groupvisitor|alice|bob|outsider) fail 'owner overlaps SOGo SSO roster';; esac
        if tail -n +7 -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z0-9-]+=)' >/dev/null; then fail 'mixed SOGo SSO fields'; fi
        terms_start=7
    fi
    if [[ $line1 == P0-COMMISSION-PLANKASSO1 ]]; then
        [[ $(awk 'NR==6{print;exit}' "$1") == board-sso-roster=three-members-plus-excluded && $(tail -n +7 -- "$1") == 'Disposable browser test site.' ]] || fail 'invalid board roster or notice'
        case $login in boardeditor|boardviewer|boardoutsider|boardexcluded) fail 'owner overlaps board SSO roster';; esac
        board_sso=enrolled; terms_start=7
    fi
    if [[ $line1 == P0-COMMISSION-SOCIALSSO1 ]]; then
        [[ $(awk 'NR==6{print;exit}' "$1") == social-sso-roster=two-members-plus-excluded ]] || fail 'missing social SSO roster'
        case $login in labreader|labvisitor|socialexcluded) fail 'owner overlaps social SSO roster';; esac
        if tail -n +7 -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z0-9-]+=)' >/dev/null; then fail 'mixed social SSO choices'; fi
        social_sso=enrolled; terms_start=7
    fi
    if [[ $line1 == P0-COMMISSION-MEDIASSO1 ]]; then
        [[ $(awk 'NR==6{print;exit}' "$1") == media-sso-roster=two-members-plus-excluded ]] || fail 'missing media SSO roster'
        case $login in mediaviewer|mediavisitor|mediaexcluded) fail 'owner overlaps media SSO roster';; esac
        if tail -n +7 -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z0-9-]+=)' >/dev/null; then fail 'mixed media SSO choices'; fi
        media_sso=enrolled; terms_start=7
    fi
    if [[ $line1 == P0-COMMISSION-HOMESSO1 ]]; then
        [[ $(awk 'NR==6{print;exit}' "$1") == home-sso-roster=resident-and-excluded ]] || fail 'missing HA SSO roster'
        case $login in homeresident|homeexcluded) fail 'owner overlaps HA SSO roster';; esac
        if tail -n +7 -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z0-9-]+=)' >/dev/null; then fail 'mixed HA SSO choices'; fi
        home_sso=enrolled; terms_start=7
    fi
    if [[ $line1 == P0-COMMISSION-FORGEJOSSO1 ]]; then
        [[ $(awk 'NR==6{print;exit}' "$1") == forgejo-sso-roster=three-members-plus-excluded ]] || fail 'missing fixed Forgejo SSO roster'
        case $login in fjowner|fjcollab|fjvisitor|fjexcluded) fail 'site owner overlaps Forgejo SSO people';; esac
        if tail -n +7 -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z0-9-]+=)' >/dev/null; then fail 'mixed Forgejo SSO choices'; fi
        forgejo_sso=enrolled; terms_start=7
    fi
    if [[ $line1 == P0-COMMISSION-HUB1 || $line1 == P0-COMMISSION-HUBSSO1 ]]; then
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
    if [[ $line1 == P0-COMMISSION-V3 || $line1 == P0-COMMISSION-V4 || $line1 == P0-COMMISSION-SEAFILENATIVE1 || $line1 == P0-COMMISSION-NTFY1 || $line1 == P0-COMMISSION-SEARCH1 || $line1 == P0-COMMISSION-ALERTMANAGER1 || $line1 == P0-COMMISSION-MAS1 || $line1 == P0-COMMISSION-ELEMENT1 || $line1 == P0-COMMISSION-GRAFANA1 || $line1 == P0-COMMISSION-GRAFANANATIVE1 || $line1 == P0-COMMISSION-GRAFANASSO1 || $line1 == P0-COMMISSION-ERP1 || $line1 == P0-COMMISSION-FINANCE1 || $line1 == P0-COMMISSION-CHORE1 || $line1 == P0-COMMISSION-CHORENATIVE1 || $line1 == P0-COMMISSION-ERPNATIVE1 || $line1 == P0-COMMISSION-FINANCENATIVE1 || $line1 == P0-COMMISSION-FINANCESSO1 ]]; then
        local field value line kind; local -A seen=(["$login"]=1); local -a roles
        if [[ $line1 == P0-COMMISSION-V3 ]]; then kind=wiki; roles=(member-a member-b nonmember); wiki_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-NTFY1 ]]; then kind=ntfy; roles=(subscriber visitor); ntfy_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-CHORE1 || $line1 == P0-COMMISSION-CHORENATIVE1 ]]; then kind=chore; roles=(assignee visitor); chore_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-FINANCENATIVE1 ]]; then kind=finance; roles=(member peer); finance_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-FINANCESSO1 ]]; then kind=finance; roles=(member peer excluded); finance_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-FINANCE1 ]]; then kind=finance; roles=(peer); finance_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-SEARCH1 ]]; then kind=search; roles=(reader excluded); search_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-ALERTMANAGER1 ]]; then kind=alertmanager; roles=(excluded); alertmanager_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-MAS1 ]]; then kind=mas; roles=(member-a member-b nonmember); mas_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-ELEMENT1 ]]; then kind=element; roles=(member-a member-b nonmember); element_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-GRAFANA1 || $line1 == P0-COMMISSION-GRAFANANATIVE1 || $line1 == P0-COMMISSION-GRAFANASSO1 ]]; then kind=grafana; roles=(maintainer viewer); grafana_roster=enrolled
        elif [[ $line1 == P0-COMMISSION-ERP1 || $line1 == P0-COMMISSION-ERPNATIVE1 ]]; then
            [[ $login == labowner ]] || fail 'invalid disposable ERP owner'
            kind=erp; roles=(restricted); erp_roster=enrolled
        else kind=seafile; roles=(reader outsider); seafile_roster=enrolled; fi
        if [[ $line1 == P0-COMMISSION-SEAFILENATIVE1 && $email != "$login@p0.invalid" ]]; then fail 'invalid native Files owner address'; fi
        for field in "${roles[@]}"; do
            line=$(awk -v n="$terms_start" 'NR==n{print;exit}' "$1"); value=${line#*=}
            [[ $line == "$kind-$field=$value" && $value =~ ^[a-z][a-z0-9]{2,23}$ && ! ${seen[$value]+yes} ]] || fail "invalid or duplicate $kind principal"
            case $value in admin|administrator|root|guest|system|default|support|rssobserver|true|false|null|yes|off|p0verify) fail "reserved $kind principal";; esac
            if [[ $line1 == P0-COMMISSION-FINANCENATIVE1 && $email == "$value@p0.invalid" ]]; then fail 'native finance member overlaps owner'; fi
            seen[$value]=1; people[$kind-$field]=$value; ((++terms_start))
        done
    fi
    if [[ $mas_roster == enrolled || $element_roster == enrolled ]] && tail -n +"$terms_start" -- "$1" | grep -aE '^(P0-COMMISSION-|[a-z][a-z0-9-]*=)' >/dev/null; then fail 'mixed Matrix policy fields'; fi
    if [[ $chore_roster == enrolled ]]; then
        for value in "$login" "${people[chore-assignee]}" "${people[chore-visitor]}"; do [[ $value =~ ^[a-z][a-z0-9]{3,19}$ ]] || fail 'invalid DoneTick login'; done
        if tail -n +"$terms_start" -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z0-9-]+=)' >/dev/null; then fail 'mixed chore commissioning fields'; fi
    fi
    if [[ $finance_roster == enrolled ]] && tail -n +"$terms_start" -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z0-9-]+=)' >/dev/null; then fail 'mixed finance commissioning fields'; fi
    if [[ $search_roster == enrolled ]] && tail -n +"$terms_start" -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z0-9-]+=)' >/dev/null; then fail 'mixed search commissioning fields'; fi
    if [[ $erp_roster == enrolled ]] && tail -n +"$terms_start" -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z0-9-]+=)' >/dev/null; then fail 'mixed ERP commissioning fields'; fi
    if [[ $grafana_roster == enrolled ]] && tail -n +"$terms_start" -- "$1" | grep -aE '^(P0-COMMISSION-|[A-Za-z][A-Za-z0-9-]*=)' >/dev/null; then fail 'mixed Grafana policy fields'; fi
    if [[ $alertmanager_roster == enrolled ]] && tail -n +"$terms_start" -- "$1" | grep -aE '^(P0-COMMISSION-|[a-z]+-(roster|member-a|member-b|nonmember|reader|outsider|excluded)=)' >/dev/null; then fail 'mixed roster fields'; fi
    tail -n +"$terms_start" -- "$1" | iconv -f UTF-8 -t UTF-8 >/dev/null || fail 'terms must be UTF-8 text'
    if tail -n +"$terms_start" -- "$1" | grep -aE '[[:cntrl:]<>]' >/dev/null; then fail 'terms must be plain text, without control characters or HTML tags'; fi
    tail -n +"$terms_start" -- "$1" | grep -aE '[^[:space:]]' >/dev/null || fail 'missing Planka terms text'
}
has_site_history() {
    local marker
    for marker in "$site/site-id" "$site/.site-id.sha256" "$site/oci-canonical" "$site/kopia-staging" "$site/site-render" "$site/site-vapid" "$site/pki" "$site/initializers" "$inputs/.pki-started" \
        "$site/ca-claims" "$site/ca-history.jsonl" "$site/ca-history.jsonl.pending" "$site/.ca-timer-cut" "$site/.ca-timer-cut.pending"; do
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
profile_choice() {
    local header=$1 declared=$2 checker
    checker=$(dirname -- "${BASH_SOURCE[0]}")/check-operator-profile
    [[ -f $declared && ! -L $declared ]] || fail 'missing commissioning requirements from release'
    if grep -Fxq operator-only-sso-v1 "$declared"; then
        [[ $header == P0-COMMISSION-OWNER1 ]] || fail 'operator image requires OWNER1 commissioning'
        cmp -s "$declared" <(printf 'operator-only-sso-v1\n') || fail 'mixed operator policy'
        [[ -f $checker && -x $checker && ! -L $checker ]] || fail 'no admitted operator profile'
        [[ $owner_mail == private-delivery && $qbt_fixture == off && $full_stack == off ]] || fail 'not an owner-only policy'
        "$checker" --installed "$(dirname -- "$declared")" >/dev/null || fail 'operator-only profile is incomplete'
        printf '%s\n' operator-only-sso-v1
    elif [[ $header == P0-COMMISSION-OWNER1 ]]; then
        fail 'owner-only site requires the matching operator image'
    else
        printf '%s\n' original
    fi
}
if [[ $1 == enroll ]]; then
    exec {lock}<"$inputs"; flock -x "$lock"
    tmp=$(mktemp -- "$site/.commission.XXXXXXXX"); stamp=$(mktemp -- "$inputs/.commission-hash.XXXXXXXX")
    trap 'rm -f -- "$tmp" "$stamp"' EXIT
    head -c 49153 > "$tmp"; validate "$tmp"
    IFS= read -r validated_header < "$tmp"
    requirements=${3:-/usr/share/p0/site-policy.list}
    selected=$(profile_choice "$validated_header" "$requirements") || fail 'operator profile refused'
    if [[ $selected == operator-only-sso-v1 ]]; then
        requirements=$(dirname -- "$requirements")/site-operator-policy.list
    fi
    [[ -f $requirements && ! -L $requirements ]] || fail 'missing commissioning requirements from release'
    if grep -Fxq workplace-roster "$requirements"; then
        [[ $workplace == enrolled ]] && cmp -s <(LC_ALL=C sort "$requirements") \
            <(printf '%s\n' board-sso-roster chore-native-roster element-roster finance-native-roster forgejo-sso-roster \
                grafana-native-roster home-sso-roster hub-sso-roster media-sso-roster owner-email owner-login planka-terms \
                social-sso-roster sogo-local-roster wiki-bound-roster workplace-roster) || fail 'invalid workplace selection'
        templates=$(dirname -- "$requirements")/site-workplace-templates
        [[ -d $templates && ! -L $templates ]] || fail 'missing workplace templates'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete workplace roster'
        done
    elif [[ $workplace != off ]]; then fail 'unexpected workplace policy'; fi
    if grep -Fxq lane-review-roster "$requirements"; then
        [[ $lane_review == enrolled ]] && cmp -s <(LC_ALL=C sort "$requirements") \
            <(printf '%s\n' element-roster forgejo-sso-roster lane-review-roster owner-email owner-login) || fail 'invalid lane review selection'
        templates=$(dirname -- "$requirements")/site-lane-review-templates
        [[ -d $templates && ! -L $templates ]] || fail 'missing lane review templates'
        for name in identity-realm.json identity-runtime.env mail-users.json mail-seed.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete lane review roster'
        done
    elif [[ $lane_review != off ]]; then fail 'unexpected lane review policy'; fi
    for profile in human parity; do
        if grep -Fxq "openbao-$profile-roster" "$requirements"; then
            [[ $openbao == "$profile" && $owner_mail == private-delivery ]] || fail 'wrong disposable Bao profile'
            templates=$(dirname -- "$requirements")/site-openbao-templates
            [[ -d $templates && ! -L $templates ]] || fail 'missing Bao templates'
            for name in identity-realm.json identity-runtime.env mail-users.json mail-seed.json; do
                [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete Bao roster'
            done
        elif [[ $openbao == "$profile" ]]; then fail 'image lacks disposable Bao selection'; fi
    done
    if grep -Fxq full-stack-sso-roster "$requirements"; then
        [[ $full_stack == enrolled ]] || fail 'full-stack SSO image requires FULLSSO1 commissioning'
        templates=$(dirname -- "$requirements")/site-full-sso-templates
        [[ -d $templates && ! -L $templates ]] || fail 'missing combined SSO templates'
        for name in identity-realm.json identity-runtime.env mail-users.json mail-seed.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete combined SSO templates'
        done
    elif [[ $full_stack == enrolled ]]; then fail 'release lacks full-stack SSO commissioning'; fi
    if grep -Fxq desk-customer-writer "$requirements"; then
        [[ $desk_writer == enrolled ]] || fail 'Customer writer requires FULLSSO9'
    elif [[ $desk_writer == enrolled ]]; then fail 'image lacks separate Customer writer'; fi
    if grep -Fxq chore-circle-lead "$requirements"; then
        [[ $chore_lead == enrolled && $chore_roster == enrolled ]] || fail 'DoneTick circle lead requires FULLSSO10'
    elif [[ $chore_lead == enrolled ]]; then fail 'image lacks separate DoneTick circle lead'; fi
    if grep -Fxq home-case-actors "$requirements"; then
        [[ $home_cases == enrolled && $home_sso == enrolled ]] || fail 'Home Assistant case actors require FULLSSO11'
    elif [[ $home_cases == enrolled ]]; then fail 'image lacks the Home Assistant case actors'; fi
    if grep -Fxq hub-notebook-allocation "$requirements"; then
        [[ $home_cases == enrolled && $hub_roster == enrolled ]] || fail 'independent Notebook allocation requires FULLSSO11'
    elif [[ $home_cases == enrolled ]]; then fail 'image lacks the independent Notebook allocation'; fi
    if grep -Fxq qbt-terminal-case "$requirements"; then
        [[ $terminal_qbt == enrolled && $qbt_fixture == off ]] || fail 'terminal transfer case requires FULLSSO12 without peers'
    elif [[ $terminal_qbt == enrolled ]]; then fail 'image lacks terminal transfer actors'; fi
    if grep -Fxq media-case-actors "$requirements"; then
        [[ $media_cases == enrolled && $media_sso == enrolled ]] || fail 'independent Jellyfin cases require FULLSSO13'
    elif [[ $media_cases == enrolled ]]; then fail 'image lacks separate media cases'; fi
    if grep -Fxq board-project-lead "$requirements"; then
        [[ $board_lead == enrolled ]] || fail 'board lead requires FULLSSO8'
    elif [[ $board_lead == enrolled ]]; then fail 'image lacks board lead'; fi
    if grep -Fxq disjoint-operator-actors "$requirements"; then
        [[ $disjoint_operators == enrolled ]] || fail 'separate operator cases require FULLSSO7'
    elif [[ $disjoint_operators == enrolled ]]; then fail 'image lacks separate operator actors'; fi
    if grep -Fxq disjoint-importer-actors "$requirements"; then
        [[ $disjoint_importer == enrolled ]] || fail 'separate importer cast requires FULLSSO6'
    elif [[ $disjoint_importer == enrolled ]]; then fail 'image lacks separate importer actors'; fi
    if grep -Fxq disjoint-social-actors "$requirements"; then
        [[ $disjoint_social == enrolled ]] || fail 'separate Mastodon casts require FULLSSO5'
    elif [[ $disjoint_social == enrolled ]]; then fail 'image lacks separate Mastodon casts'; fi
    if grep -Fxq disjoint-files-actors "$requirements"; then
        [[ $disjoint_files == enrolled ]] || fail 'Files actor image requires FULLSSO4'
    elif [[ $disjoint_files == enrolled ]]; then fail 'image lacks separate Files actors'; fi
    if grep -Fxq disjoint-case-actors "$requirements"; then
        [[ $disjoint_cases == enrolled && $full_stack == enrolled ]] || fail 'case-specific actor image requires FULLSSO3'
    elif [[ $disjoint_cases == enrolled ]]; then fail 'image lacks disjoint case actors'; fi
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
    if grep -Fxq chore-native-roster "$requirements"; then
        [[ $chore_roster == enrolled && ( $owner_mail == off || $workplace == enrolled ) ]] && ! grep -Fxq chore-roster "$requirements" || fail 'direct DoneTick image requires fresh CHORENATIVE1 commissioning'
        templates=$(dirname -- "$requirements")/site-chore-native-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks native chore roster templates'
        for name in donetick-actor-enroll.env donetick-outsider-signup.json donetick-app-nonmember-signup.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete native chore roster templates'
        done
    elif grep -Fxq chore-roster "$requirements"; then
        [[ $chore_roster == enrolled && $owner_mail == private-delivery ]] || fail 'disposable DoneTick image requires fresh CHORE1 commissioning'
        templates=$(dirname -- "$requirements")/site-chore-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks chore roster templates'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json donetick-actor-enroll.env donetick-outsider-signup.json donetick-app-nonmember-signup.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete chore roster templates'
        done
    elif [[ $chore_roster == enrolled ]]; then fail 'release lacks the disposable chore roster profile'; fi
    if grep -Fxq finance-native-roster "$requirements"; then
        [[ $finance_roster == enrolled && ( $owner_mail == off || $workplace == enrolled ) && ${people[finance-member]+yes} ]] && ! grep -Fxq finance-roster "$requirements" || fail 'direct finance requires FINANCENATIVE1 commissioning'
        templates=$(dirname -- "$requirements")/site-finance-native-templates
        [[ -d $templates && ! -L $templates && -f $templates/firefly-onboarding.env && ! -L $templates/firefly-onboarding.env ]] || fail 'missing native finance enrollment template'
    elif grep -Fxq finance-roster "$requirements" || grep -Fxq finance-sso-roster "$requirements"; then
        if grep -Fxq finance-sso-roster "$requirements"; then
            [[ $finance_roster == enrolled && $owner_mail == private-delivery && ${people[finance-excluded]+yes} ]] && ! grep -Fxq finance-roster "$requirements" || fail 'generated finance SSO requires FINANCESSO1 commissioning'
        else
            [[ $finance_roster == enrolled && $owner_mail == private-delivery && ! ${people[finance-excluded]+yes} ]] || fail 'disposable finance image requires fresh FINANCE1 commissioning'
        fi
        templates=$(dirname -- "$requirements")/site-finance-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks finance roster templates'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete finance roster templates'
        done
    elif [[ $finance_roster == enrolled ]]; then fail 'release lacks the disposable finance roster profile'; fi
    if grep -Fxq erp-native-roster "$requirements"; then
        [[ $erp_roster == enrolled && $owner_mail == off ]] && ! grep -Fxq erp-roster "$requirements" || fail 'direct Desk image requires ERPNATIVE1 commissioning'
        templates=$(dirname -- "$requirements")/site-erp-native-templates
        [[ -d $templates && ! -L $templates && -f $templates/erp-site-bootstrap.env && ! -L $templates/erp-site-bootstrap.env ]] || fail 'missing native Desk roster template'
    elif grep -Fxq erp-roster "$requirements"; then
        [[ $erp_roster == enrolled && $owner_mail == private-delivery ]] || fail 'disposable ERP image requires fresh ERP1 commissioning'
        templates=$(dirname -- "$requirements")/site-erp-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks ERP roster templates'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json caddy.json erp-site-bootstrap.env; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete ERP roster templates'
        done
    elif [[ $erp_roster == enrolled ]]; then
        fail 'release lacks the disposable ERP roster profile'
    fi
    if grep -Fxq grafana-native-roster "$requirements"; then
        [[ $grafana_roster == enrolled && ( $owner_mail == off || $workplace == enrolled ) ]] || fail 'native Grafana image requires GRAFANANATIVE1 commissioning'
    elif grep -Fxq grafana-sso-roster "$requirements"; then
        [[ ( $full_stack == enrolled || $validated_header == P0-COMMISSION-GRAFANASSO1 ) && $grafana_roster == enrolled && $owner_mail == private-delivery ]] || fail 'generated Grafana SSO requires GRAFANASSO1'
        templates=$(dirname -- "$requirements")/site-grafana-sso-templates
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete OIDC roster'
        done
    elif [[ $grafana_roster == enrolled ]]; then
        [[ $owner_mail == private-delivery && $validated_header == P0-COMMISSION-GRAFANA1 ]] || fail 'release lacks native Grafana profile'
        templates=$(dirname -- "$requirements")/site-grafana-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks Grafana roster support'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json caddy.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete Grafana roster templates'
        done
    fi
    if [[ $hub_roster == enrolled && $hub_native == off ]]; then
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
    if grep -Fxq wiki-bound-roster "$requirements"; then
        [[ $owner_mail == private-delivery && $wiki_roster == enrolled && ${people[wiki-member-a]-} == handbookalice && ${people[wiki-member-b]-} == handbookbob && ${people[wiki-nonmember]-} == handbookvisitor ]] || fail 'generated Wiki SSO requires the bound handbook roster'
    fi
    if grep -Fxq wiki-native-roster "$requirements"; then
        [[ $wiki_native == enrolled && $owner_mail == off ]] || fail 'direct Wiki.js requires WIKINATIVE1'
    elif [[ $wiki_native == enrolled ]]; then fail 'release lacks native Wiki.js roster'; fi
    if grep -Fxq sogo-native-roster "$requirements"; then
        [[ $sogo_roster == enrolled && $owner_mail == off ]] || fail 'direct SOGo requires SOGO1 commissioning'
    fi
    if grep -Fxq sogo-local-roster "$requirements"; then
        [[ $localmail == enrolled && ( $owner_mail == off || $workplace == enrolled ) ]] || fail 'direct local delivery requires LOCALMAIL1 commissioning'
    fi
    if [[ $sogo_roster == enrolled || $localmail == enrolled ]]; then
        templates=$(dirname -- "$requirements")/site-sogo-templates
        if [[ $localmail == enrolled ]]; then templates=$(dirname -- "$requirements")/site-localmail-templates; fi
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks SOGo roster'
        for name in mail-seed.json mail-users.json sogo-setup.sql sogo.conf; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete SOGo roster'
        done
    fi
    if grep -Fxq hub-sso-roster "$requirements"; then
        [[ ( $full_stack == enrolled || $workplace == enrolled || $validated_header == P0-COMMISSION-HUBSSO1 ) && $hub_roster == enrolled && $owner_mail == private-delivery ]] || fail 'Hub OIDC roster requires HUBSSO1'
    elif [[ $validated_header == P0-COMMISSION-HUBSSO1 ]]; then fail 'release lacks Hub OIDC roster'; fi
    if grep -Fxq hub-native-roster "$requirements"; then
        [[ $hub_native == enrolled && $owner_mail == off ]] || fail 'Hub native roster requires HUBNATIVE1'
    elif [[ $hub_native == enrolled ]]; then fail 'release lacks Hub native roster'; fi
    if grep -Eq '^sogo-(local-)?sso-roster$' "$requirements"; then
        sogo_expected=enrolled
        if [[ $full_stack == enrolled ]] && grep -Fxq 'P0_SOGO_PROFILE=shared-site' "$(dirname -- "$requirements")/site-templates/sogo-session.env"; then sogo_expected=shared; fi
        if grep -Fxq sogo-local-sso-roster "$requirements"; then sogo_expected=delivery; fi
        [[ $sogo_sso == "$sogo_expected" && $owner_mail == private-delivery ]] || fail 'SOGo SSO roster requires matching SOGOSSO1 commissioning'
        templates=$(dirname -- "$requirements")/site-sogo-sso-templates
        [[ -d $templates && ! -L $templates ]] || fail 'missing SOGo SSO templates'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json sogo-setup.sql sogo.conf; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete SOGo SSO roster'
        done
    elif [[ $sogo_sso != off ]]; then fail 'release lacks SOGo SSO roster'; fi
    if grep -Fxq board-sso-roster "$requirements"; then
        [[ $board_sso == enrolled && $owner_mail == private-delivery ]] || fail 'board SSO roster requires PLANKASSO1 commissioning'
        templates=$(dirname -- "$requirements")/site-board-sso-templates
        [[ -d $templates && ! -L $templates ]] || fail 'missing board SSO templates'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json planka-oidc-subjects.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete board SSO roster'
        done
    elif [[ $board_sso == enrolled ]]; then fail 'release lacks board SSO roster'; fi
    if grep -Fxq social-sso-roster "$requirements"; then
        [[ $social_sso == enrolled && $owner_mail == private-delivery ]] || fail 'social SSO roster requires SOCIALSSO1 commissioning'
        templates=$(dirname -- "$requirements")/site-social-sso-templates
        [[ -d $templates && ! -L $templates ]] || fail 'missing social SSO templates'
        for name in mastodon-oidc-subjects.json identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete social SSO roster'
        done
    elif [[ $social_sso == enrolled ]]; then fail 'release lacks social SSO roster'; fi
    if grep -Fxq media-sso-roster "$requirements"; then
        [[ $media_sso == enrolled && $owner_mail == private-delivery ]] || fail 'media SSO roster requires fresh MEDIASSO1 commissioning'
        templates=$(dirname -- "$requirements")/site-media-sso-templates
        [[ -d $templates && ! -L $templates ]] || fail 'missing media SSO roster'
        for name in jellyfin-oidc-subjects.json identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete media SSO roster'
        done
    elif [[ $media_sso == enrolled ]]; then fail 'release lacks media SSO roster'; fi
    if grep -Fxq home-sso-roster "$requirements"; then
        [[ $home_sso == enrolled && $owner_mail == private-delivery ]] || fail 'HA SSO roster requires fresh HOMESSO1 commissioning'
        templates=$(dirname -- "$requirements")/site-home-sso-templates
        [[ -d $templates && ! -L $templates ]] || fail 'missing HA SSO roster'
        for name in homeassistant-oidc-subjects.json identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete HA SSO roster'
        done
    elif [[ $home_sso == enrolled ]]; then fail 'release lacks HA SSO roster'; fi
    if grep -Fxq forgejo-sso-roster "$requirements"; then
        [[ $forgejo_sso == enrolled && $owner_mail == private-delivery && $forgejo_roster == off ]] || fail 'Forgejo SSO requires fresh FORGEJOSSO1 commissioning'
        templates=$(dirname -- "$requirements")/site-forgejo-sso-templates
        [[ -d $templates && ! -L $templates ]] || fail 'missing Forgejo issuer roster'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete Forgejo issuer roster'
        done
    elif [[ $forgejo_sso == enrolled ]]; then fail 'release does not require the Forgejo SSO profile'; fi
    if grep -Fxq forgejo-native-roster "$requirements"; then
        [[ $forgejo_roster == enrolled && $owner_mail == off ]] || fail 'direct Forgejo image requires fresh FORGEJO1 commissioning'
    fi
    if [[ $forgejo_roster == enrolled ]]; then
        f=$(dirname -- "$requirements")/site-forgejo-templates/forgejo-migration.env
        [[ -f $f && ! -L $f && ! -L ${f%/*} ]] || fail 'release lacks the fresh Forgejo roster'
    fi
    if [[ $selected == original && $owner_mail != off && ! -d $(dirname -- "$requirements")/site-mail-templates ]]; then fail 'release does not provide private owner mail'; fi
    if [[ $wiki_roster == enrolled && ! -d $(dirname -- "$requirements")/site-wiki-templates ]]; then fail 'release does not provide the requested wiki roster'; fi
    if [[ $ntfy_roster == enrolled ]]; then
        templates=$(dirname -- "$requirements")/site-ntfy-templates
        [[ -d $templates && ! -L $templates && -x /usr/libexec/p0/ntfy-original ]] || fail 'release lacks complete ntfy original-state support'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json ntfy-config.yml caddy.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete ntfy roster templates'
        done
    fi
    if [[ $search_roster == enrolled ]]; then
        templates=$(dirname -- "$requirements")/site-search-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks search roster'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete search roster templates'
        done
    fi
    if [[ $alertmanager_roster == enrolled ]]; then
        templates=$(dirname -- "$requirements")/site-alertmanager-templates
        [[ -d $templates && ! -L $templates ]] || fail 'release lacks Alertmanager roster'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete Alertmanager roster'
        done
    fi
    if [[ $validated_header == P0-COMMISSION-SEAFILENATIVE1 ]]; then
        templates=$(dirname -- "$requirements")/site-seafile-native-templates
        [[ $owner_mail == off && -d $templates && ! -L $templates && -f $templates/seafile-users.json && ! -L $templates/seafile-users.json ]] || fail 'release lacks commissioned native Files roster'
    elif [[ $seafile_roster == enrolled && -d $(dirname -- "$requirements")/site-seafile-oidc-templates ]]; then
        templates=$(dirname -- "$requirements")/site-seafile-oidc-templates
        [[ $owner_mail == private-delivery && ! -L $templates ]] || fail 'unsafe Files OIDC roster'
        for name in identity-realm.json identity-runtime.env mail-seed.json mail-users.json seafile-users.json seafile-oidc.json; do
            [[ -f $templates/$name && ! -L $templates/$name ]] || fail 'incomplete Files OIDC roster'
        done
    elif [[ $seafile_roster == enrolled ]]; then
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
    if [[ $1 == profile ]]; then
        IFS= read -r verified_header < "$policy"
        profile_choice "$verified_header" "$3"
    elif [[ $1 == value ]]; then
        case $3 in
            owner-login) printf %s "$login";; owner-email) printf %s "$email";;
            workplace-roster) printf %s "$workplace";;
            lane-review-roster) printf %s "$lane_review";;
            full-stack-sso-roster) printf %s "$full_stack";;
            disjoint-case-actors) printf %s "$disjoint_cases";;
            desk-customer-writer) printf %s "$desk_writer";;
            erp-writer) [[ $desk_writer == enrolled ]] || fail 'no separate Customer writer'; printf %s deskwriter;;
            board-project-lead) printf %s "$board_lead";;
            board-lead) [[ $board_lead == enrolled ]] || fail 'no board project lead'; printf %s boardlead;;
            disjoint-operator-actors) printf %s "$disjoint_operators";;
            op-metrics-operator|op-metrics-denied|op-exporter-operator|op-exporter-denied|op-identity-operator|op-identity-denied|op-backup-operator|op-backup-denied|op-guard-operator|op-guard-denied)
                [[ $disjoint_operators == enrolled ]] || fail 'no shared-site operator cast'
                name=${3#op-}; printf %s "${name/-/}";;
            disjoint-importer-actors) printf %s "$disjoint_importer";;
            importer-member|importer-peer|importer-excluded)
                [[ $disjoint_importer == enrolled ]] || fail 'no shared-site importer cast'
                case $3 in importer-member) printf importwriter;; importer-peer) printf importpeer;; importer-excluded) printf importdenied;; esac;;
            disjoint-social-actors) printf %s "$disjoint_social";;
            social-writer|social-phone-poster|social-phone-receiver|social-phone-visitor|social-phone-excluded)
                [[ $disjoint_social == enrolled ]] || fail 'no shared-site social cast'
                if [[ $3 == social-phone-excluded ]]; then printf socialphonedenied; else printf %s "${3//-/}"; fi;;
            disjoint-files-actors) printf %s "$disjoint_files";;
            seafile-writer|office-writer|office-reader|office-outsider|files-phone-writer|files-phone-reader|files-phone-outsider)
                [[ $disjoint_files == enrolled ]] || fail 'no disjoint Files roster'
                case $3 in seafile-writer) printf fileswriter;; office-*) printf 'office%s' "${3#office-}";; files-phone-*) printf 'phonefiles%s' "${3#files-phone-}";; esac;;
            grafana-excluded) [[ $disjoint_cases == enrolled ]] || fail 'no separate Grafana exclusion'; printf dashdenied;;
            chat-phone-member-a|chat-phone-member-b|chat-phone-nonmember|call-web-member-a|call-web-member-b|call-web-nonmember|call-phone-member-a|call-phone-member-b|call-phone-nonmember)
                [[ $disjoint_cases == enrolled ]] || fail 'no separate Matrix case roster'
                printf %s "${3//-/}";;
            board-sso-roster) printf %s "$board_sso";;
            board-editor|board-viewer|board-outsider|board-excluded) [[ $board_sso == enrolled ]] || fail 'no board SSO roster'; printf 'board%s' "${3#board-}";;
            social-sso-roster) printf %s "$social_sso";;
            social-reader|social-visitor|social-excluded) [[ $social_sso == enrolled ]] || fail 'no social SSO roster'; case $3 in social-reader) printf labreader;; social-visitor) printf labvisitor;; *) printf socialexcluded;; esac;;
            media-sso-roster) printf %s "$media_sso";;
            media-case-actors) printf %s "$media_cases";;
            media-web-viewer|media-web-visitor|media-web-excluded|media-phone-viewer|media-phone-visitor|media-phone-excluded)
                [[ $media_cases == enrolled ]] || fail 'no commissioned media case actors'; printf %s "${3//-/}";;
            media-viewer|media-visitor|media-excluded) [[ $media_sso == enrolled ]] || fail 'no media SSO roster'; printf 'media%s' "${3#media-}";;
            home-sso-roster) printf %s "$home_sso";;
            qbt-terminal-case) printf %s "$terminal_qbt";;
            qbt-operator|qbt-denied)
                [[ $terminal_qbt == enrolled && $qbt_fixture == off ]] || fail 'no terminal transfer actor'; printf 'transfer%s' "${3#qbt-}";;
            home-case-actors) printf %s "$home_cases";;
            home-web-resident|home-web-observer|home-web-excluded|home-phone-resident|home-phone-observer|home-phone-excluded)
                [[ $home_cases == enrolled ]] || fail 'no Home Assistant case actors'; printf %s "${3//-/}";;
            home-resident|home-excluded) [[ $home_sso == enrolled ]] || fail 'no HA SSO roster'; printf 'home%s' "${3#home-}";;
            forgejo-sso-roster) printf %s "$forgejo_sso";;
            forgejo-fjowner|forgejo-fjcollab|forgejo-fjvisitor|forgejo-fjexcluded) [[ $forgejo_sso == enrolled ]] || fail 'no Forgejo SSO roster'; printf %s "${3#forgejo-}";;
            forgejo-roster) printf %s "$forgejo_roster";;
            sogo-roster) printf %s "$sogo_roster";;
            sogo-sso-roster) printf %s "$sogo_sso";;
            sogo-oidc-visitor|sogo-oidc-excluded|sogo-oidc-reader) [[ $sogo_sso == delivery || ( $sogo_sso == enrolled && $3 != sogo-oidc-reader ) ]] || fail 'no matching SOGo SSO roster'; printf 'sogo%s' "${3#sogo-oidc-}";;
            sogo-oidc-writer|sogo-oidc-guest|sogo-oidc-sender|sogo-oidc-receiver|sogo-oidc-other|sogo-oidc-draftdenied|sogo-oidc-postdenied)
                [[ $full_stack == enrolled && $sogo_sso == shared ]] || fail 'no disjoint SOGo roster'; printf 'sogo%s' "${3#sogo-oidc-}";;
            post-writer) [[ $full_stack == enrolled && $sogo_sso == shared ]] || fail 'no disjoint envelope control'; printf postwriter;;
            localmail-roster) printf %s "$localmail";;
            localmail-alice|localmail-bob|localmail-outsider) [[ $localmail == enrolled || $sogo_sso == delivery ]] || fail 'no local delivery roster'
                if [[ $workplace == enrolled ]]; then
                    case $3 in localmail-alice) printf postwriter;; localmail-bob) printf postreader;; localmail-outsider) printf postvisitor;; esac
                else printf %s "${3#localmail-}"; fi;;
            mas-roster) printf %s "$mas_roster";;
            mas-member-a|mas-member-b|mas-nonmember) [[ $mas_roster == enrolled ]] || fail 'no MAS roster'; printf %s "${people[$3]}";;
            element-roster) printf %s "$element_roster";;
            element-member-a|element-member-b|element-nonmember) [[ $element_roster == enrolled ]] || fail 'no Element roster'; printf %s "${people[$3]}";;
            erp-roster) printf %s "$erp_roster";;
            erp-restricted) [[ $erp_roster == enrolled ]] || fail 'no ERP roster'; printf %s "${people[$3]}";;
            grafana-roster) printf %s "$grafana_roster";;
            grafana-maintainer|grafana-viewer) [[ $grafana_roster == enrolled ]] || fail 'no Grafana roster'; printf %s "${people[$3]}";;
            hub-native-roster) printf %s "$hub_native";;
            hub-roster) printf %s "$hub_roster";;
            hub-notelab|hub-notevisitor) [[ $home_cases == enrolled && $hub_roster == enrolled ]] || fail 'no independent Notebook roster'; printf %s "${3#hub-}";;
            hub-alice|hub-bob|hub-outsider) [[ $hub_roster == enrolled ]] || fail 'no Hub roster'; printf %s "${3#hub-}";;
            prometheus-roster) printf %s "$prometheus_roster";;
            prometheus-excluded) [[ $prometheus_roster == enrolled ]] || fail 'no Prometheus roster'; printf %s metricsvisitor;;
            sogo-owner|sogo-outsider) [[ $sogo_roster == enrolled ]] || fail 'no SOGo roster';
                if [[ $3 == sogo-owner ]]; then printf groupwriter; else printf groupvisitor; fi;;
            wiki-native-roster) printf %s "$wiki_native";;
            wiki-roster) printf %s "$wiki_roster";;
            wiki-member-a|wiki-member-b|wiki-nonmember) [[ $wiki_roster == enrolled ]] || fail 'no wiki roster'; printf %s "${people[$3]}";;
            ntfy-roster) printf %s "$ntfy_roster";;
            ntfy-subscriber|ntfy-visitor) [[ $ntfy_roster == enrolled ]] || fail 'no ntfy roster'; printf %s "${people[$3]}";;
            seafile-roster) printf %s "$seafile_roster";;
            seafile-reader|seafile-outsider) [[ $seafile_roster == enrolled ]] || fail 'no Seafile roster'; printf %s "${people[$3]}";;
            chore-roster) printf %s "$chore_roster";;
            chore-circle-lead) printf %s "$chore_lead";;
            chore-lead) [[ $chore_lead == enrolled ]] || fail 'no separate DoneTick circle lead'; printf %s tasklead;;
            chore-assignee|chore-visitor) [[ $chore_roster == enrolled ]] || fail 'no chore roster'; printf %s "${people[$3]}";;
            finance-roster) printf %s "$finance_roster";;
            finance-member|finance-peer|finance-excluded) [[ $finance_roster == enrolled && ${people[$3]+yes} ]] || fail 'no finance roster'; printf %s "${people[$3]}";;
            search-roster) printf %s "$search_roster";;
            search-reader|search-excluded) [[ $search_roster == enrolled ]] || fail 'no search roster'; printf %s "${people[$3]}";;
            alertmanager-roster) printf %s "$alertmanager_roster";;
            alertmanager-excluded) [[ $alertmanager_roster == enrolled ]] || fail 'no Alertmanager roster'; printf %s "${people[$3]}";;
            openbao-profile) printf %s "$openbao";;
            baoalice|baobob) [[ $openbao == human || $openbao == parity ]] || fail 'no disposable Bao roster'; printf %s "$3";;
            owner-mail) printf %s "$owner_mail";;
            planka-terms) tail -n +"$terms_start" -- "$policy";;
            qbt-fixture) printf %s "$qbt_fixture";;
            qbt-legal) [[ $legal == true ]] || fail 'qBittorrent notice not accepted by site operator'; printf true;;
            *) fail 'unknown policy field';;
        esac
    fi
fi

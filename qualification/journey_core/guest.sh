#!/bin/bash
# Disposable VM only. No upstream listener or ACL changes.
set -Eeuo pipefail
umask 077
workplace_case=no
if [[ ${P0_CA_TRANSPORT:-} == local ]]; then
    [[ -S /proc/self/fd/3 && -f /run/p0-ca-fresh/claimed ]]
    for dev in /sys/class/net/*; do [[ ! -e $dev/device ]]; done
    if [[ ${2:-} == workplace-case ]]; then
        if [[ $1 == ca-workplace || -n ${P0_CA_GROUP:-} ]]; then
            group=$(<"$CREDENTIALS_DIRECTORY/p0-ca-journey")
            [[ ( $group == workplace.private || $group == workplace.integrated ) &&
               $(<"$CREDENTIALS_DIRECTORY/p0-ca-disruptive") == "$group" ]]
            cmp "$CREDENTIALS_DIRECTORY/p0-commission-v1" /var/lib/p0/commission.policy
            if [[ $1 == ca-workplace ]]; then [[ -z ${P0_CA_GROUP:-} ]]
            else
                [[ $P0_CA_GROUP == "$group" && $P0_CA_CASE == "$1" ]]
                if [[ $1 == searxng ]]; then [[ $group == workplace.integrated ]]; fi
            fi
        else
            case $1 in donetick-direct|grafana-direct|firefly-direct|localmail-direct) :;; *) exit 1;; esac
        fi
        workplace_case=yes
    fi
elif [[ ${2:-} == workplace-case ]]; then
    [[ -c /dev/virtio-ports/net.p0.workplace-cases && -f $CREDENTIALS_DIRECTORY/p0-workplace-peer ]]
    workplace_case=yes
else
    exec 3>/dev/ttyS1
    stty -F /dev/ttyS1 raw -echo
fi
if [[ $workplace_case == yes ]]; then
    grep -Fxq workplace-roster /usr/share/p0/site-policy.list
    [[ $(/usr/libexec/p0/site-commission value /var/lib/p0 workplace-roster) == enrolled ]]
fi
# Only bounded failure categories may cross the wire.
ha_handoff=
if [[ ${1:-} == homeassistant-sso && ${2:-} == shared-sso ]]; then ha_handoff=95; fi
trap 'if [[ -n $ha_handoff ]]; then exit "$ha_handoff"; fi; echo "FAILED line $LINENO" >&3' ERR
if [[ $1 != ca-workplace ]]; then printf '\nP0-OBSERVER-STARTED\n' >&3; fi
site=/var/lib/p0
if [[ $1 == qbt-terminal ]]; then
    trap 'exit 100' ERR
    [[ ${2:-} == shared-sso && ${P0_CASE_ROSTER:-} == qbt-terminal ]]
    [[ $(/usr/libexec/p0/site-commission value "$site" qbt-terminal-case) == enrolled ]]
    [[ $(/usr/libexec/p0/site-commission value "$site" qbt-fixture) == off ]]
    grep -Fq '"v3/qbittorrent/r1":"application_sso"' /usr/share/p0/auth-plan.json
    systemctl is-active -q p0-appliance.service
    systemctl is-active -q p0v3-vm-qbittorrent-session.service
    units=$(systemctl list-unit-files --no-legend --plain)
    grep -Eq '^p0-appliance\.service[[:space:]]' <<< "$units"
    if grep -Eq '^p0.*(qbt|qbittorrent).*peer\.' <<< "$units"; then exit 1; fi
    for iface in /sys/class/net/*; do [[ ! -e $iface/device ]] || exit 101; done
    trap 'exit 102' ERR
    dir=$(mktemp -d /run/p0-terminal-qbt.XXXXXXXX); trap 'rm -rf -- "$dir"' EXIT
    for kind in issuer mailbox; do
        /usr/libexec/p0/owner-access "qbt-operator-$kind" "$dir/owner-$kind"
        /usr/libexec/p0/owner-access "qbt-denied-$kind" "$dir/outsider-$kind"
    done
    owner=$(/usr/libexec/p0/site-commission value "$site" owner-login)
    python3 -IB "$CREDENTIALS_DIRECTORY/p0-full-actor-check" "$site/inputs/identity-realm.json" "$dir" "${P0_FULL_CLAIMS:?}" "$owner" "${P0_FULL_ROLES:?}" || { code=$?; case $code in 80|81) exit "$code";; *) exit 102;; esac; }
    cp "$site/inputs/"{identity,mail}-ca.pem "$dir/"
    cp "$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt" "$dir/edge-ca.pem"
    actual=$(find "$dir" -mindepth 1 -maxdepth 1 -type f -printf '%f\n' | LC_ALL=C sort | paste -sd ,)
    [[ $actual == "${P0_FULL_ITEMS:?}" ]]
    python3 -IB "$CREDENTIALS_DIRECTORY/p0-qbt-native-guest" "$dir" sso terminal >&3 || exit $?
    exit 0
fi
check_deadline=$((SECONDS+750))
if [[ $1 == searxng ]] && grep -Fxq workplace-roster /usr/share/p0/site-policy.list; then
    check_deadline=$((SECONDS+1950))
fi
report_at=$((SECONDS+180))
until systemctl is-active --quiet p0-appliance.service; do
    if ((SECONDS>=report_at)); then
        # Drain all jobs under pipefail; head can close a busy installation's pipe early.
        pending=$(systemctl list-jobs --no-legend --plain | awk '$2 ~ /^p0[-a-z0-9.]+$/ && ++seen<=12 {print $2}' | paste -sd ' ' -)
        printf 'P0-WAIT %s\n' "${pending:-no-jobs}" >&3
        if [[ $1 == homeassistant-sso && ${2:-} != shared-sso ]]; then
            # Known units and states only.
            for role in identity-realm-init identity-db-finalize keycloak caddy auth-gateway homeassistant; do
                unit=p0v3-vm-$role.service
                state=$(timeout 3 systemctl show -P SubState "$unit" 2>/dev/null || :)
                case $state in dead|start-pre|start|start-post|running|exited|failed|auto-restart) ;; *) state=unknown;; esac
                printf 'P0-HA-JOB %d %s %s\n' "$SECONDS" "$role" "$state" >&3
            done
        fi
        report_at=$((SECONDS+60))
    fi
    failed=$(systemctl --failed --no-legend --plain --no-pager | awk '/^p0/{print $1}')
    if [[ -n $failed ]]; then
        if [[ $failed == *p0v3-vm-donetick-actors-init.service* ]]; then
            # No raw diagnostics.
            logs=$(timeout 4 journalctl -b -u p0v3-vm-donetick-actors-init.service --no-pager -o cat -n 60 || :)
            for stage in guard ready signup login reply stop persist; do
                if grep -Fq "enrollment stopped at stage $stage;" <<< "$logs"; then failed+=" diag-enrollment-$stage"; fi
            done
        fi
        if [[ $failed == *p0v3-vm-caddy.service* ]]; then
            logs=$(journalctl -b -u p0v3-vm-caddy.service --no-pager -o cat -n 100 || :)
            for category in 'unknown field' 'loading module' 'no such file' 'permission denied' 'address already in use' 'invalid configuration' 'certificate' 'timed out' 'connection refused' 'exec format' 'no space left'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-caddy-${category// /-}"; fi
            done
        fi
        if [[ $1 == jellyfin-sso && $failed == *p0v3-vm-jellyfin.service* ]]; then
            logs=$(journalctl -b -u p0v3-vm-jellyfin.service --no-pager -o cat -n 100 || :)
            for category in 'container create' 'permission denied' 'health check' 'startup wizard' 'database' 'migration' 'No such file' 'segfault' 'read-only' 'plugin' 'exit code' 'timed out' 'ready'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-${category,,}"; fi
            done
        fi
        if [[ $1 == mastodon* && $failed == *p0v3-vm-mastodon-redis-bridge.service* ]]; then
            logs=$(journalctl -b -u p0v3-vm-mastodon-redis-bridge.service --no-pager -o cat -n 120 || :)
            for category in 'foreign mastodon' 'foreign source-attested' 'source attestation changed' 'provider info state changed' 'provider info frame' 'unreviewed provider native version' 'unexpected provider hello' 'authenticated bridge readiness' 'authenticated bridge resp3 hello' 'unsafe broker input' 'unprotected native script' 'connection refused' 'permission denied' 'not found' 'timeout'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-${category// /-}"; fi
            done
        fi
        if [[ $1 == mastodon* && $failed == *p0v3-vm-sidekiq.service* ]]; then
            logs=$(journalctl -b -u p0v3-vm-sidekiq.service --no-pager -o cat -n 100 || :)
            for category in 'RedisClient' 'LoadError' 'ArgumentError' 'NameError' 'SyntaxError' 'openid' 'invalid' 'permission' 'unapproved native Mastodon Redis operation' 'unexpected' 'timeout' 'read-only'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-${category,,}"; fi
            done
        fi
        if [[ $1 == mastodon* && $failed == *p0v3-vm-sidekiq.service* ]]; then
            logs=$(journalctl -b -u p0v3-vm-mastodon-redis-bridge.service --no-pager -o cat -n 120 || :)
            for phase in request auth hello policy provider; do
                if grep -Fxq -- "mastodon-bridge-refusal-$phase" <<< "$logs"; then failed+=" diag-bridge-$phase"; fi
            done
            for kind in script client queue process other; do
                if grep -Fxq -- "mastodon-bridge-policy-$kind" <<< "$logs"; then failed+=" diag-bridge-policy-$kind"; fi
            done
        fi
        if [[ ( $1 == mastodon-sso || $1 == planka-sso ) && $failed == *p0-site-prepare.service* ]]; then
            logs=$(journalctl -b -u p0-site-prepare.service --no-pager -o cat -n 100 || :)
            for category in 'unknown slot' 'missing' 'ambiguous' 'commission' 'binding' 'unsafe' 'render' 'caddy' 'unable' 'unsupported' 'foreign' 'permission' 'invalid' 'input' 'policy'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-${category// /-}"; fi
            done
        fi
        if [[ $1 == planka-sso && $failed == *planka* ]]; then
            logs=$(journalctl -b -u p0v3-vm-planka-init.service -u p0v3-vm-planka.service --no-pager -o cat -n 100 || :)
            for category in 'roster setup failed' 'Cannot find module' 'Invalid board issuer configuration' 'Cannot read properties' 'permission denied' 'network' 'address already in use' 'timed out' 'read-only' 'validation' 'migration' 'No such file' 'constraint'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-${category// /-}"; fi
            done
        fi
        if [[ $1 == kopia-sso && $failed == *p0v3-vm-mail-init.service* ]]; then
            logs=$(journalctl -b -u p0v3-vm-mail-init.service --no-pager -o cat -n 70 || :)
            for category in 'permission denied' 'address already in use' 'connection refused' 'unavailable' 'timeout' 'no such file' 'volume' 'requires an empty' 'mount' 'invalid' 'config' 'exec' 'dependency' 'oom' 'status=125' 'status=1/'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-$(tr -cs 'a-z0-9' '-' <<< "$category")"; fi
            done
        fi
        if [[ $1 == livekit* && $failed == *p0v3-vm-rtc-authorizer.service* ]]; then
            logs=$(journalctl -b -u p0v3-vm-rtc-authorizer.service --no-pager -o cat -n 100 || :)
            for category in 'connection refused' 'deadline exceeded' 'certificate' 'no such host' 'no such file' 'permission denied' 'health check' 'not ready' 'invalid' '401' '403' 'timeout'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-${category// /-}"; fi
            done
        fi
        if [[ $1 == onlyoffice* && $failed == *p0v3-vm-onlyoffice-docservice.service* ]]; then
            logs=$(journalctl -b -u p0v3-vm-onlyoffice-docservice.service --no-pager -o cat -n 100 || :)
            for category in 'permission denied' 'cannot find module' 'address already in use' 'connection refused' 'no such file' 'not found' 'read-only' 'segfault' 'oom' 'health check' 'unknown configuration' 'license'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-${category// /-}"; fi
            done
            for pair in '/run/office:local-config' '/etc/onlyoffice:vendor-config' '/var/log/onlyoffice:vendor-log' '/var/www/onlyoffice:vendor-tree' '/state:writable-state' '/tmp:temp' 'eacces:node-eacces' 'exec:exec' 'sqlite:sqlite'; do
                if grep -Fiq -- "${pair%:*}" <<< "$logs"; then failed+=" diag-${pair#*:}"; fi
            done
        fi
        if [[ ( $1 == wikijs || $1 == wiki-direct ) && $failed == *wikijs* ]]; then
            logs=$(journalctl -b -u p0v3-vm-wikijs-init.service -u p0v3-vm-wikijs.service -u p0v3-vm-wikijs-db-finalize.service --no-pager -o cat -n 120 || :)
            for category in 'typeerror' 'syntaxerror' 'referenceerror' 'err_module_not_found' 'err_package_path_not_exported' 'no such file' 'read-only file system' 'permission denied' 'certificate' 'connection refused' 'database initialization error' 'migration ledger' 'relation does not exist' 'invalid sealed wiki' 'cannot seal' 'table' 'worker' 'unable to read configuration' 'timeout'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-${category// /-}"; fi
            done
        fi
        if [[ $1 == erpnext* && $failed == *p0v3-vm-erp-native-site-install.service* ]]; then
            logs=$(journalctl -b -u p0v3-vm-erp-native-site-install.service --no-pager -o cat -n 120 || :)
            for category in 'p0-erp-v16-proof-checked' 'p0-erp-v16-native-install-start' 'p0-erp-v16-native-install-return' 'p0-erp-v16-native-refusal' 'safe_native_import' 'execute_in_shell' 'restore_database' 'bootstrap_database' 'import_db_from_sql' 'get_db' 'get_connection_settings' 'create_connection' 'make_key' 'install_db' 'make_site_dirs' 'install_app' 'toggle_scheduler' 'update_site_config' 'runtimeerror' 'valueerror' 'calledprocesserror' 'responseerror' 'validationerror' 'programmingerror' 'typeerror' 'attributeerror' 'importerror' 'modulenotfounderror' 'operationalerror' 'permissionerror' 'systemexit' 'unapproved native erp redis operation' 'native import refused' 'native import command changed' 'no such file' 'read-only' 'certificate'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-${category// /-}"; fi
            done
            for stage in site-verified roles-installed settings-updated owner-inserted roster-inserted actors-committed readback-complete; do
                if grep -Fxq -- "p0-erp-v16-native-$stage" <<< "$logs"; then failed+=" diag-p0-erp-v16-native-$stage"; fi
            done
            actor=$(grep -E '^p0-erp-v16-actor-refusal (insert|password) [a-z]{1,26}( [a-z_]{1,28}){0,15}$' <<< "$logs" | tail -1 || :)
            if [[ -n $actor ]]; then
                actor=${actor//_/-}; failed+=" diag-${actor// /-}"
            fi
            if grep -Eq '^p0-erp-v16-native-refusal [a-z -]+\bconnect\b' <<< "$logs"; then
                failed+=' diag-native-connect'
            fi
        fi
        if [[ $failed == *p0-vm-metrics.service* ]]; then
            logs=$(journalctl -b -u p0-vm-metrics.service --no-pager -o cat -n 80 || :)
            for category in 'unknown flag' 'template:' 'no such field' 'exit status' 'overflow' 'invalid character' 'missing Podman container name' 'statfs' 'no such file' 'permission denied' 'signal: killed' 'timeout' 'control group'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-$(tr -cs 'a-z' '-' <<< "$category" | tr -d '\n')"; fi
            done
        fi
        failed=${failed//$'\n'/ }
        printf 'FAILED %s\n' "${failed//_/-}" >&3; exit 1
    fi
    if [[ ${P0_LINKED_OBSERVER:-} != 1 ]] && ((SECONDS>=check_deadline)); then
        pending=$(systemctl list-jobs --no-legend --plain | awk '$2 ~ /^p0[-a-z0-9.]+$/ {print $2}' | head -20 | paste -sd ' ' -)
        failed="p0-startup ${pending:-no-jobs}"
        if [[ $1 != seafile* && $1 != onlyoffice* ]]; then
            printf 'FAILED %s\n' "$failed" >&3; exit 1
        fi
        for unit in p0v3-vm-seafile-backend.service p0v3-vm-seafile-files.service p0v3-vm-keycloak.service p0-site-prepare.service; do
            logs=$(journalctl -b -u "$unit" --no-pager -o cat -n 60 || :)
            for category in 'NameError' 'ImportError' 'ModuleNotFoundError' 'ImproperlyConfigured' 'KeyError' 'SyntaxError' 'failed' 'TLS' 'No such file' 'Invalid'; do
                if grep -Fiq -- "$category" <<< "$logs"; then
                    tag=${category,,}; failed+=" diag-${unit#p0v3-vm-}-${tag// /-}"
                fi
            done
        done
        printf 'FAILED %s\n' "$failed" >&3; exit 1
    fi
    sleep 2
done
suite=$1
review_pair=no
if [[ $suite == element-sso && ${2:-} != shared-sso ]] && grep -Fxq lane-review-roster /usr/share/p0/site-policy.list; then
    [[ $(/usr/libexec/p0/site-commission value "$site" lane-review-roster) == enrolled ]]
    review_pair=yes
fi
if [[ $suite == forgejo-sso || $review_pair == yes ]]; then
    grep -Fxq forgejo-sso-roster /usr/share/p0/site-policy.list
    grep -Fq '"v2/forgejo/r5":"application_sso"' /usr/share/p0/auth-plan.json
    [[ $(/usr/libexec/p0/site-commission value "$site" forgejo-sso-roster) == enrolled && ! -e $site/volumes/forgejo-bootstrap/forgejo-people ]]
    for setting in 'ENABLE_INTERNAL_SIGNIN = false' 'ACCOUNT_LINKING = disabled' 'USERNAME = userid'; do grep -Fxq "$setting" "$site/inputs/forgejo-runtime.ini"; done
fi
if [[ $suite == donetick-stock ]]; then
    grep -Fxq chore-native-roster /usr/share/p0/site-policy.list
    [[ $(/usr/libexec/p0/site-commission value "$site" owner-mail) == off ]]
    python3 -IB "$CREDENTIALS_DIRECTORY/p0-direct-database" direct >/dev/null 2>&1
    suite=donetick-direct
fi
if [[ $suite == element-sso ]]; then
    grep -Fq '"mode":"sso"' /usr/share/p0/auth-plan.json
    grep -Fq '"v3/element/r2":"application_sso"' /usr/share/p0/auth-plan.json
    grep -A1 -Fx 'passwords:' "$site/inputs/mas.yaml" | grep -Fxq '  enabled: false'
    suite=element
fi
case $suite in
    ca-workplace) [[ ${P0_CA_TRANSPORT:-} == local && $workplace_case == yes && -n ${group:-} ]];;
    node-exporter-sso)
        grep -Fq '"v3/node-exporter/r2":"via:prometheus"' /usr/share/p0/auth-plan.json
        grep -Fq '"prometheus":"keycloak_gate"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" prometheus-roster) == enrolled ]]
        systemctl is-active --quiet p0v3-vm-node-exporter.service;;
    seafile|ntfy|element|forgejo|prometheus|grafana|alertmanager) [[ $(/usr/libexec/p0/site-commission value "$site" "$suite-roster") == enrolled ]];;
    forgejo-sso) :;;
    grafana-sso)
        grep -Fxq grafana-sso-roster /usr/share/p0/site-policy.list
        grep -Fq '"v3/grafana/r3":"application_sso"' /usr/share/p0/auth-plan.json
        [[ ! -e $site/grafana-personal && ! -e $site/inputs/grafana-runtime.env ]]
        for setting in GF_AUTH_GENERIC_OAUTH_VALIDATE_ID_TOKEN=true GF_AUTH_BASIC_ENABLED=false GF_AUTH_GENERIC_OAUTH_USE_PKCE=true; do grep -Fxq "$setting" "$site/inputs/grafana-oidc.env"; done;;
    grafana-direct)
        grep -Fq '"v3/grafana/r3":"native"' /usr/share/p0/auth-plan.json
        grep -Fxq grafana-native-roster /usr/share/p0/site-policy.list
        if [[ $workplace_case == yes ]]; then
            [[ ! -e $site/inputs/grafana-oidc.env && -f $site/inputs/grafana-runtime.env ]]
        else
            [[ $(/usr/libexec/p0/site-commission value "$site" owner-mail) == off && ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]]
        fi;;
    forgejo-direct)
        grep -Fxq 'forgejo-native-roster' /usr/share/p0/site-policy.list
        grep -Fq '"v2/forgejo/r5":"native"' /usr/share/p0/auth-plan.json
        grep -Fq '"mode":"direct"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" forgejo-roster) == enrolled && $(/usr/libexec/p0/site-commission value "$site" owner-mail) == off ]]
        [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]];;
    element-direct)
        grep -Fq '"mode":"direct"' /usr/share/p0/auth-plan.json
        grep -Fq '"v3/element/r2":"native"' /usr/share/p0/auth-plan.json
        [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]]
        ! grep -Eq 'upstream_oauth2|client_id: matrix-mas$|https://auth\.datamancy\.net/' "$site/inputs/mas.yaml" || exit 1
        grep -Fxq '  password_registration_enabled: false' "$site/inputs/mas.yaml";;
    crowdsec) [[ $(/usr/libexec/p0/site-commission value "$site" prometheus-roster) == enrolled ]]
        systemctl is-active --quiet p0v3-vm-guard-decisions.service;;
    kopia-sso)
        [[ $(/usr/libexec/p0/site-commission value "$site" prometheus-roster) == enrolled ]]
        grep -Fq '"v3/kopia/r1":"scoped_operator_sso"' /usr/share/p0/auth-plan.json
        systemctl is-active --quiet p0-kopia-op.service
        [[ -S /run/p0-kopia-op/operator.sock && ! -e /run/p0-kopia-custody ]];;
    jellyfin-case-sso)
        grep -Fq '"v3/jellyfin/r1":"application_sso"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" media-case-actors) == enrolled ]]
        image=$(awk -F '\t' '$1=="jellyfin.oci" {print $2}' /usr/share/p0/images.tsv)
        [[ $image =~ ^[a-f0-9]{64}$ && $(podman inspect --format '{{.Image}}' p0v3-vm-jellyfin) == "$image" ]]
        [[ -s $site/volumes/jellyfin-config/config/p0-media-links.json ]];;
    jellyfin-sso)
        grep -Fq '"v3/jellyfin/r1":"application_sso"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" media-sso-roster) == enrolled && $(podman inspect --format '{{.Image}}' p0v3-vm-jellyfin) == 53ce948c63c3fffab681fac9ff6bf24fb553264df1b0fc8c3a0418de747446f8 ]]
        [[ ! -e $site/volumes/jellyfin-config/config/p0-media-links.json ]];;
    jellyfin|jellyfin-direct) systemctl is-active --quiet p0v3-vm-jellyfin.service
        [[ $(podman inspect --format '{{.Image}}' p0v3-vm-jellyfin) == a81663f07062e519e0caabb60c00f5e76730e47e66e317ecc5a416791cc8cf09 ]]
        if [[ $suite == jellyfin-direct ]]; then
            grep -Fq '"mode":"direct"' /usr/share/p0/auth-plan.json
            grep -Fq '"v3/jellyfin/r1":"native"' /usr/share/p0/auth-plan.json
            [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]]
        fi;;
    mastodon|mastodon-direct|mastodon-sso) systemctl is-active --quiet p0v3-vm-mastodon.service
        if [[ $suite == mastodon-direct ]]; then
            grep -Fq '"v3/mastodon/r5":"native"' /usr/share/p0/auth-plan.json
            [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]]
        elif [[ $suite == mastodon-sso ]]; then
            grep -Fq '"v3/mastodon/r5":"application_sso"' /usr/share/p0/auth-plan.json
            [[ $(/usr/libexec/p0/site-commission value "$site" social-sso-roster) == enrolled ]]
        fi;;
    planka) systemctl is-active --quiet p0v3-vm-planka.service;;
    planka-sso)
        systemctl is-active --quiet p0v3-vm-planka.service
        grep -Fq '"v3/planka/r2":"application_sso"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" board-sso-roster) == enrolled ]];;
    seafile-direct|seafile-sso)
        [[ $(/usr/libexec/p0/site-commission value "$site" seafile-roster) == enrolled ]]
        if [[ $suite == seafile-direct ]]; then
            grep -Fq '"v3/seafile/r2":"native"' /usr/share/p0/auth-plan.json
            [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]]
        else grep -Fq '"v3/seafile/r2":"application_sso"' /usr/share/p0/auth-plan.json; fi;;
    onlyoffice|onlyoffice-direct|onlyoffice-sso)
        [[ $(/usr/libexec/p0/site-commission value "$site" seafile-roster) == enrolled ]]
        if [[ $suite == onlyoffice-direct ]]; then
            grep -Fq '"v3/onlyoffice/r1":"via:seafile"' /usr/share/p0/auth-plan.json
            [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]]
        fi;;
    sogo) [[ $(/usr/libexec/p0/site-commission value "$site" sogo-roster) == enrolled ]];;
    sogo-sso) grep -Fq '"v3/sogo/r2":"application_sso"' /usr/share/p0/auth-plan.json
        if [[ ${2:-} == shared-sso ]]; then
            [[ $(/usr/libexec/p0/site-commission value "$site" sogo-sso-roster) == shared ]]
        else [[ $(/usr/libexec/p0/site-commission value "$site" sogo-sso-roster) == enrolled ]]; fi;;
    localmail*)
        if [[ $suite != localmail ]]; then
            grep -Fq '"v3/mailserver/r1":"via:sogo"' /usr/share/p0/auth-plan.json
        fi
        if [[ $suite == localmail-sso ]]; then
            grep -Fq '"v3/sogo/r2":"application_sso"' /usr/share/p0/auth-plan.json
            if [[ ${2:-} == shared-sso ]]; then
                [[ $(/usr/libexec/p0/site-commission value "$site" sogo-sso-roster) == shared ]]
            else [[ $(/usr/libexec/p0/site-commission value "$site" sogo-sso-roster) == delivery ]]; fi
        else
            [[ $(/usr/libexec/p0/site-commission value "$site" localmail-roster) == enrolled ]]
        fi;;
    donetick-sso) [[ $(/usr/libexec/p0/site-commission value "$site" chore-roster) == enrolled ]]
        case $(podman inspect --format '{{.Image}}' p0v3-vm-donetick) in
            b52f6f64c93d26289e92e181d16a8d85b101828dd3beeb717f4b2adc4284fff0) [[ -c /dev/virtio-ports/net.datamancy.leaf ]];;
            26d144d78b833bd45f396510eeab43788b6917d40013efbeefb60374b5f97d05) ;;
            *) false;;
        esac
        grep -Fxq '  type: postgres' "$site/inputs/donetick-selfhosted.yaml"
        grep -Fq '"donetick":"gated_application_sso"' /usr/share/p0/auth-plan.json
        grep -Fxq 'disable_password_auth: true' "$site/inputs/donetick-selfhosted.yaml";;
    donetick|donetick-direct) [[ $(/usr/libexec/p0/site-commission value "$site" chore-roster) == enrolled ]]
        [[ $(podman inspect --format '{{.Image}}' p0v3-vm-donetick) == 6555694885b06a6b77a1cd138adaab16f222eef4f39cc0e6202df2f1f0df16a0 ]]
        grep -Fxq '  type: postgres' "$site/inputs/donetick-selfhosted.yaml";;
    firefly-direct)
        grep -Fq '"v3/firefly-iii/r5":"native"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" finance-roster) == enrolled ]]
        if [[ $workplace_case == no ]]; then
            [[ $(/usr/libexec/p0/site-commission value "$site" owner-mail) == off ]]
            for id in keycloak auth-gateway; do [[ ! -e /etc/containers/systemd/p0v3-vm-$id.container ]]; done
        fi
        for id in firefly-sso firefly-importer-sso; do [[ ! -e /etc/containers/systemd/p0v3-vm-$id.container ]]; done
        grep -Fxq AUTHENTICATION_GUARD=web "$site/inputs/firefly-runtime.env";;
    firefly-sso) grep -Fq '"v3/firefly-iii/r5":"application_sso"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" finance-excluded) == ledgerdenied ]];;
    firefly) [[ $(/usr/libexec/p0/site-commission value "$site" finance-roster) == enrolled ]];;
    searxng) [[ $(/usr/libexec/p0/site-commission value "$site" search-roster) == enrolled ]];;
    erpnext-direct)
        grep -Fq '"v3/erpnext/r1":"native"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" owner-mail) == off && $(/usr/libexec/p0/site-commission value "$site" erp-roster) == enrolled ]]
        [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]];;
    erpnext-sso) [[ $(/usr/libexec/p0/site-commission value "$site" erp-roster) == enrolled ]]
        grep -Fq '"erpnext":"gated_application_sso"' /usr/share/p0/auth-plan.json
        [[ -s $site/volumes/erp-config/p0-desk-links.json ]];;
    erpnext) [[ $(/usr/libexec/p0/site-commission value "$site" erp-roster) == enrolled ]];;
    jupyterhub-sso|jupyter-notebook-sso)
        grep -Fq '"v3/jupyterhub/r1":"application_sso"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" hub-roster) == enrolled ]]
        [[ $(podman inspect --format '{{.Image}}' p0v3-vm-hub-controller) == 99442803567d293e43a5373dc2152992dc06bb1f2e057a7b4436cc13b8f2192f ]]
        grep -q '^P0_HUB_DB_URL=postgresql+psycopg2://' "$site/inputs/jupyterhub-hub.env";;
    jupyterhub-direct)
        grep -Fq '"v3/jupyterhub/r1":"native"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" hub-native-roster) == enrolled && ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]];;
    jupyterhub) [[ $(/usr/libexec/p0/site-commission value "$site" hub-roster) == enrolled ]];;
    wiki-direct) [[ $(/usr/libexec/p0/site-commission value "$site" wiki-native-roster) == enrolled ]]
        [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]];;
    wikijs) [[ $(/usr/libexec/p0/site-commission value "$site" wiki-roster) == enrolled ]];;
    homeassistant-sso)
        grep -Fq '"homeassistant":"application_sso"' /usr/share/p0/auth-plan.json || exit 90
        grep -Fxq home-sso-roster /usr/share/p0/site-policy.list || exit 91
        [[ $(/usr/libexec/p0/site-commission value "$site" home-sso-roster) == enrolled ]] || exit 91
        expected_ha=$(awk -F '\t' '$1=="homeassistant.oci" {print $2; count++} END {if(count!=1) exit 1}' /usr/share/p0/images.tsv) || exit 106
        [[ $expected_ha =~ ^[0-9a-f]{64}$ ]] || exit 106
        ha_error=$(mktemp /run/p0-ha-inspect.XXXXXXXX) || exit 107
        if ! actual_ha=$(podman container inspect --format '{{.Image}}' p0v3-vm-homeassistant 2>"$ha_error"); then
            # Keep all Podman text in the guest; never include it in the receipt.
            diagnostic=$(head -c 4096 -- "$ha_error") || diagnostic=
            rm -f -- "$ha_error"
            if ! systemctl is-active --quiet p0v3-vm-homeassistant.service; then
                result=$(systemctl show -P Result p0v3-vm-homeassistant.service) || exit 110
                status=$(systemctl show -P ExecMainStatus p0v3-vm-homeassistant.service) || exit 110
                case $result:$status in
                    oom-kill:*) exit 114;;
                    signal:*|exit-code:137) exit 115;;
                    exit-code:125) exit 120;;
                    exit-code:126|exit-code:127) exit 121;;
                    exit-code:*)
                        # Never expose journal lines.
                        history=$(timeout 4 journalctl -b -u p0v3-vm-homeassistant.service -n 120 -o cat --no-pager 2>/dev/null | head -c 32768 || :)
                        case ${history,,} in
                            *'no space left on device'*) exit 122;;
                            *'database is locked'*|*'disk i/o error'*) exit 123;;
                            *'permissionerror:'*|*'permission denied'*) exit 124;;
                            *'certificate verify failed'*|*'unable to get local issuer certificate'*) exit 125;;
                            *'cannot allocate memory'*|*'out of memory'*) exit 126;;
                            *'configuration is invalid'*|*'invalid config for'*) exit 127;;
                            *) exit 116;;
                        esac;;
                    timeout:*) exit 117;;
                    dependency:*) exit 118;;
                    success:0) exit 119;;
                    *) exit 110;;
                esac
            fi
            case ${diagnostic,,} in
                *'no such container'*|*'no container with name or id'*|*'no such object'*) exit 111;;
                *'permission denied'*|*'operation not permitted'*) exit 112;;
                *'out of memory'*|*'cannot allocate memory'*|*'resource temporarily unavailable'*) exit 113;;
                *) exit 107;;
            esac
        fi
        rm -f -- "$ha_error"
        # Podman may serialize an image ID as a digest or bare hex. Compare
        # the immutable ID to the compiler-verified archive, never a tag.
        actual_ha=${actual_ha#sha256:}
        [[ $actual_ha =~ ^[0-9a-f]{64}$ ]] || exit 108
        [[ $actual_ha == "$expected_ha" ]] || exit 109
        grep -Fxq '  auth_providers: []' "$site/volumes/homeassistant-config/configuration.yaml" || exit 93;;
    homeassistant-direct)
        grep -Fq '"home-native":"native"' /usr/share/p0/auth-plan.json
        [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]];;
    homeassistant) [[ $(/usr/libexec/p0/site-commission value "$site" owner-mail) == private-delivery ]];;
    *) exit 1;;
esac
if [[ -n $ha_handoff ]]; then ha_handoff=96; fi
listen=10.0.2.15
if [[ ${P0_CA_TRANSPORT:-} == local ]]; then
    listen=127.0.0.1
else
# Only the MAC assigned by vm.py, on QEMU's restricted user network. No default route.
for addr in /sys/class/net/*/address; do
    if [[ $(<"$addr") == 52:54:00:70:00:01 ]]; then nic=${addr%/address}; nic=${nic##*/}; break; fi
done
busybox ip link set "${nic:?missing test NIC}" up
fi
shared=no
if [[ ${2:-} == shared-sso ]]; then
    grep -Fxq full-stack-sso-roster /usr/share/p0/site-policy.list
    [[ $(/usr/libexec/p0/site-commission value "$site" full-stack-sso-roster) == enrolled ]]
    shared=yes
fi
variant=${P0_CASE_ROSTER:-original}
chat_prefix=element; member_a=chatalice
if [[ $variant != original ]]; then
    [[ $shared == yes && $(/usr/libexec/p0/site-commission value "$site" disjoint-case-actors) == enrolled ]]
    case $1:$variant in
        element-sso:chat-phone|element:call-web|element:call-phone)
            chat_prefix=$variant; member_a=${variant//-/}membera;;
        seafile-sso:files-web|seafile-sso:files-phone|onlyoffice-sso:office-files)
            [[ $(/usr/libexec/p0/site-commission value "$site" disjoint-files-actors) == enrolled ]];;
        jupyter-notebook-sso:hub-notebook)
            [[ $(/usr/libexec/p0/site-commission value "$site" home-case-actors) == enrolled ]];;
        jellyfin-case-sso:media-web|jellyfin-case-sso:media-phone)
            [[ $(/usr/libexec/p0/site-commission value "$site" media-case-actors) == enrolled ]];;
        homeassistant-sso:home-web|homeassistant-sso:home-phone)
            [[ $(/usr/libexec/p0/site-commission value "$site" home-case-actors) == enrolled ]];;
        donetick-sso:chore-circle-lead)
            [[ $(/usr/libexec/p0/site-commission value "$site" chore-circle-lead) == enrolled ]];;
        erpnext-sso:desk-customer-writer)
            [[ $(/usr/libexec/p0/site-commission value "$site" desk-customer-writer) == enrolled ]];;
        planka-sso:board-project-lead)
            [[ $(/usr/libexec/p0/site-commission value "$site" board-project-lead) == enrolled ]];;
        prometheus:op-metrics|prometheus:op-identity|node-exporter-sso:op-exporter|crowdsec:op-guard|kopia-sso:op-backup)
            [[ $(/usr/libexec/p0/site-commission value "$site" disjoint-operator-actors) == enrolled ]];;
        firefly-sso:finance-importer)
            [[ $(/usr/libexec/p0/site-commission value "$site" disjoint-importer-actors) == enrolled ]];;
        mastodon-sso:social-web|mastodon-sso:social-phone)
            [[ $(/usr/libexec/p0/site-commission value "$site" disjoint-social-actors) == enrolled ]];;
        grafana-sso:dash-excluded) :;; *) exit 1;;
    esac
fi
managed_direct=no
if [[ $listen == 127.0.0.1 ]]; then
    [[ ! -c /dev/virtio-ports/net.datamancy.leaf && ! -c /dev/virtio-ports/net.p0.workplace-cases ]]
elif [[ -c /dev/virtio-ports/net.datamancy.leaf ]]; then
    if [[ $shared == yes ]]; then
        # The public edge assigned this restricted NIC before client handoff.
        busybox ip addr show dev "$nic" | grep -Fq 'inet 10.0.2.15/24 '
    else
        test "$1" = donetick-stock
        python3 -IB -c 'import json; from pathlib import Path; assert json.loads(Path("/usr/share/p0/domain.json").read_text())["profile"] == "datamancy-direct-v1"'
        # domain-link owns this interface and exposes only the verified TLS frontend.
        managed_direct=yes
    fi
elif [[ $workplace_case == yes ]]; then
    busybox ip addr show dev "$nic" | grep -Fq 'inet 10.0.2.15/24 '
    systemctl is-active --quiet pw-caddy.service pw-mail.service pw-workplace-edge.service
elif [[ $shared == no || ! -e /run/p0-full-sso-network ]]; then
    busybox ip addr add 10.0.2.15/24 dev "$nic"
else
    busybox ip addr show dev "$nic" | grep -Fq 'inet 10.0.2.15/24 '
fi
proxy() {
    local address
    address=$(podman inspect --format "{{with index .NetworkSettings.Networks \"p0v3-vm-net-$1\"}}{{.IPAddress}}{{end}}" "p0v3-vm-$2")
    if [[ $suite == homeassistant-direct && $1 == home-web && $2 == caddy && $3 == 443 ]]; then
        [[ $address == 172.30.250.6 ]] # The sole trusted proxy on HA's pinned /29.
    else
        [[ $address =~ ^10\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
    fi
    if [[ ( $workplace_case == yes && ( $listen != 127.0.0.1 || -n ${P0_CA_GROUP:-} ) ) || ( $shared == yes && -e /run/p0-full-sso-network ) ]]; then
        systemctl is-active --quiet "pw-$2.service"
        return
    fi
    systemd-run --quiet --unit="pw-$2" /usr/bin/systemd-socket-activate -l "$listen:$3" /usr/lib/systemd/systemd-socket-proxyd "$address:$3"
}
if [[ $workplace_case == yes ]]; then
    proxy identity-web caddy 443
elif [[ $suite == donetick-direct ]]; then
    [[ $(/usr/libexec/p0/site-commission value "$site" owner-mail) == off ]]
    [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]]
    grep -Fq '"mode":"direct"' /usr/share/p0/auth-plan.json
    if [[ $managed_direct == no ]]; then proxy donetick-web caddy 443; fi
elif [[ ( $suite == sogo || $suite == localmail || $suite == localmail-direct ) ]] && grep -Fqs '"mode":"direct"' /usr/share/p0/auth-plan.json; then
    [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]]
    proxy sogo-web caddy 443
elif [[ $suite == wiki-direct ]]; then proxy wikijs-web caddy 443
elif [[ $suite == homeassistant-direct ]]; then proxy home-web caddy 443
elif [[ $suite == grafana-direct ]]; then proxy grafana-web caddy 443
elif [[ $suite == jellyfin-direct ]]; then proxy media-web caddy 443
elif [[ $suite == planka ]] && grep -Fqs '"v3/planka/r2":"native"' /usr/share/p0/auth-plan.json; then
    [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]]
    proxy planka-web caddy 443
elif [[ $suite == onlyoffice-direct || $suite == seafile-direct ]]; then proxy seafile-web caddy 443
elif [[ $suite == mastodon-direct ]]; then proxy mastodon-web caddy 443
elif [[ $suite == jupyterhub-direct ]]; then proxy hub-web caddy 443
elif [[ $suite == forgejo-direct ]]; then proxy forgejo-web caddy 443
elif [[ $suite == firefly-direct ]]; then proxy firefly-web caddy 443
elif [[ $suite == erpnext-direct ]]; then proxy erp-web caddy 443
elif [[ $suite == element-direct ]]; then proxy element-web caddy 443
else proxy identity-web caddy 443; fi
if [[ ( $suite == searxng || $suite == planka-sso ) && $workplace_case == no && $shared == no && -f ${CREDENTIALS_DIRECTORY:?}/p0-workplace-peer ]]; then
    # Disposable sibling VM only. No TAP, LAN uplink, default route or mail forwarding.
    grep -Fxq link-v1 "$CREDENTIALS_DIRECTORY/p0-workplace-peer"
    peer=
    for addr in /sys/class/net/*/address; do
        if [[ $(<"$addr") == 52:54:00:50:00:03 ]]; then peer=${addr%/address}; peer=${peer##*/}; break; fi
    done
    busybox ip link set "${peer:?missing private peer NIC}" up
    busybox ip addr add 10.77.0.1/30 dev "$peer"
    peer_edge=$(podman inspect --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-identity-web"}}{{.IPAddress}}{{end}}' p0v3-vm-caddy)
    [[ $peer_edge =~ ^10\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
    systemd-run --quiet --unit=pw-workplace-edge /usr/bin/systemd-socket-activate -l 10.77.0.1:443 /usr/lib/systemd/systemd-socket-proxyd "$peer_edge:443"
    if [[ -c /dev/virtio-ports/net.p0.workplace-cases ]]; then
        [[ $suite == searxng && $(/usr/libexec/p0/site-commission value "$site" workplace-roster) == enrolled ]]
        python3 -IB - workplace >&3 2>/dev/null <<'END_PUBLIC_DATABASE_PROBE' || exit 1
raise SystemExit(1)  # @DATABASE_PROBE@
END_PUBLIC_DATABASE_PROBE
        printf 'P0-WORKPLACE-DATABASES\n' >&3
        mail_peer=$(podman inspect --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-mail-data"}}{{.IPAddress}}{{end}}' p0v3-vm-mail)
        [[ $mail_peer =~ ^10\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
        for port in 2465 2993; do
            systemd-run --quiet --unit="pw-workplace-$port" /usr/bin/systemd-socket-activate -l "10.77.0.1:$port" /usr/lib/systemd/systemd-socket-proxyd "$mail_peer:$port"
        done
    fi
fi
case $suite in homeassistant-direct|grafana-direct|forgejo|forgejo-direct|sogo|localmail|localmail-direct|wiki-direct|jellyfin|jellyfin-direct|jupyterhub-direct|planka|mastodon|mastodon-direct|seafile-direct|onlyoffice-direct|donetick-direct|element-direct|erpnext-direct|firefly-direct) mail=no;; *) mail=yes;; esac
if [[ $mail == yes ]]; then proxy identity-mail mail 2993; fi
if [[ $suite == ca-workplace ]]; then
    export P0_CA_GROUP=$group
    exec /bin/bash "$CREDENTIALS_DIRECTORY/p0-workplace-cases" "$0"
fi
if [[ $shared == yes ]]; then : > /run/p0-full-sso-network; fi
dir=$(mktemp -d /run/p0-browser.XXXXXXXX)
trap 'rm -rf "$dir"' EXIT
seed_jellyfin_media() {
    # Synthetic media only.
    podman exec --user 1000 p0v3-vm-jellyfin mkdir /media/field-clips
    podman exec --user 1000 p0v3-vm-jellyfin /usr/lib/jellyfin-ffmpeg/ffmpeg -nostdin -v error -n \
        -f lavfi -i color=c=red:size=320x180:rate=10:duration=420 \
        -f lavfi -i sine=frequency=440:duration=420 \
        -vf "drawbox=w=iw:h=ih:color=blue:t=fill:enable='between(t,90,255)'" \
        -c:v libx264 -preset ultrafast -g 10 -pix_fmt yuv420p -c:a aac -movflags +faststart '/media/field-clips/Field Clock.mp4'
}
if [[ $suite == jellyfin-case-sso ]]; then
    cast=${variant#media-}
    [[ $cast == web || $cast == phone ]]
    for pair in reader:viewer outsider:visitor nonmember:excluded; do
        role=${pair#*:}; login=$(/usr/libexec/p0/site-commission value "$site" "media-$cast-$role")
        for kind in issuer mailbox; do
            f=$site/site-render/slots/media-$cast-$role-$kind
            [[ -f $f && ! -L $f && $(stat -c '%u:%g:%a:%h:%s' "$f") == 0:0:400:1:32 ]]
            who=$login; [[ $kind != mailbox ]] || who+=@p0.home.arpa
            { printf 'login=%s\ninitial-password=' "$who"; od -An -v -tx1 "$f" | tr -d '[:space:]'; echo; } > "$dir/${pair%:*}-$kind"
        done
    done
    python3 -IB - "$site" "$cast" > "$dir/media-subjects" <<'PY'
import json,pathlib,sys,uuid
s=pathlib.Path(sys.argv[1]); cast=sys.argv[2]; assert cast in ('web','phone')
realm=json.loads((s/'inputs/identity-realm.json').read_bytes())['users']
subjects=json.loads((s/'inputs/jellyfin-oidc-subjects.json').read_bytes())
links=json.loads((s/'volumes/jellyfin-config/config/p0-media-links.json').read_bytes())
expected_roles={'owner',*(f'{c}-{r}' for c in ('web','phone') for r in ('viewer','visitor'))}
assert set(subjects)==expected_roles and set(subjects.values())==set(links)
assert len({uuid.UUID(i) for i in links.values()})==len(links)==5
out={}
for role in ('viewer','visitor','excluded'):
    u,=[u for u in realm if u['username']==f'media{cast}{role}' and u['groups']==[]]; sub=str(uuid.UUID(u['id']))
    out[role]=sub
    if role=='excluded': assert sub not in links
    else:
        assert subjects[f'{cast}-{role}']==sub
        out[role+'Native']=str(uuid.UUID(links[sub]))
print(json.dumps(out))
PY
elif [[ $suite == jellyfin || $suite == jellyfin-direct || $suite == jellyfin-sso ]]; then
    if [[ $suite == jellyfin-sso ]]; then
        /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
        /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
        for pair in reader:viewer outsider:visitor nonmember:excluded; do
            role=${pair#*:}; login=$(/usr/libexec/p0/site-commission value "$site" "media-$role")
            for kind in issuer mailbox; do
                f=$site/site-render/slots/media-$role-$kind
                [[ -f $f && ! -L $f && $(stat -c '%u:%g:%a:%h:%s' "$f") == 0:0:400:1:32 ]]
                who=$login; [[ $kind != mailbox ]] || who+=@p0.home.arpa
                { printf 'login=%s\ninitial-password=' "$who"; od -An -v -tx1 "$f" | tr -d '[:space:]'; echo; } > "$dir/${pair%:*}-$kind"
            done
        done
        python3 -IB - "$site" > "$dir/media-subjects" <<'PY'
import json, pathlib, sys, uuid
s=pathlib.Path(sys.argv[1])/'inputs'; data=json.loads((s/'identity-realm.json').read_bytes())['users']
roles={}
for role, name in [('owner','labowner'),('viewer','mediaviewer'),('visitor','mediavisitor'),('excluded','mediaexcluded')]:
    u,=[u for u in data if u['username']==name]; roles[role]=str(uuid.UUID(u['id']))
assert json.loads((s/'jellyfin-oidc-subjects.json').read_bytes()) == {r:v for r,v in roles.items() if r!='excluded'}
print(json.dumps(roles))
PY
    fi
elif [[ $suite == mastodon-sso ]]; then
    case $variant in
        original) /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
            /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
            pairs=(reader:reader outsider:visitor nonmember:excluded);;
        social-web) pairs=(owner:writer reader:reader outsider:visitor nonmember:excluded);;
        social-phone) pairs=(owner:phone-receiver reader:phone-poster outsider:phone-visitor nonmember:phone-excluded);;
        *) exit 1;;
    esac
    for pair in "${pairs[@]}"; do
        for kind in issuer mailbox; do /usr/libexec/p0/owner-access "social-${pair#*:}-$kind" "$dir/${pair%:*}-$kind"; done
    done
    podman exec -i -e "P0_SOCIAL_CAST=$variant" p0v3-vm-mastodon bin/rails runner - > "$dir/social-bindings" <<'RB'
ids = Identity.where(provider: 'openid_connect').includes(user: :account)
rows = ids.to_h do |link|
  user = link.user
  raise 'not an ordinary local subject' unless user.functional? && user.role.everyone? && user.account.local?
  [user.account.username, {sub: link.uid, id: user.account.id.to_s}]
end
cast = ENV.fetch('P0_SOCIAL_CAST')
original = %w[labowner labreader labvisitor]
web = %w[socialwriter labreader labvisitor]
phone = %w[socialphonereceiver socialphoneposter socialphonevisitor]
requested = {'original' => original, 'social-web' => web, 'social-phone' => phone}.fetch(cast)
expected = cast == 'original' ? original : (['labowner'] + web + phone)
raise 'unexpected commissioned roster' unless rows.keys.sort == expected.sort && ids.size == expected.size
puts rows.slice(*requested).to_json
RB
elif [[ $suite == mastodon || $suite == mastodon-direct ]]; then
    /usr/libexec/p0/owner-access mastodon "$dir/owner-native"
    podman exec -i p0v3-vm-mastodon bin/rails runner - < "$CREDENTIALS_DIRECTORY/p0-social-people" > "$dir/.people"
    for pair in reader:labreader outsider:labvisitor; do
        handle=${pair#*:}; pass=$(awk -v user="$handle" '$1=="P0SOCIAL" && $2==user {print $3}' "$dir/.people")
        [[ $pass =~ ^[a-f0-9]{64}$ ]]; printf 'login=%s@p0.invalid\ninitial-password=%s\n' "$handle" "$pass" > "$dir/${pair%:*}-native"
    done
    rm "$dir/.people"
elif [[ $suite == planka-sso ]]; then
    if [[ $variant == board-project-lead ]]; then
        for kind in issuer mailbox; do /usr/libexec/p0/owner-access "board-lead-$kind" "$dir/owner-$kind"; done
    else
        /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
        /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
    fi
    for actor in member-a:editor member-b:viewer outsider:outsider nonmember:excluded; do
        for kind in issuer mailbox; do /usr/libexec/p0/owner-access "board-${actor#*:}-$kind" "$dir/${actor%:*}-$kind"; done
    done
elif [[ $suite == planka ]]; then
    /usr/libexec/p0/owner-access planka "$dir/owner-native"
elif [[ $suite == localmail* ]]; then
    envelope="$dir/owner-native"; envelope_args=()
    if [[ $workplace_case == yes ]]; then envelope_args=(--disjoint); fi
    if [[ $suite == localmail-sso && $shared == yes ]]; then
        for actor in owner:sender reader:receiver outsider:other nonmember:postdenied; do
            for kind in issuer mailbox; do /usr/libexec/p0/owner-access "sogo-oidc-${actor#*:}-$kind" "$dir/${actor%:*}-$kind"; done
        done
        envelope="$dir/envelope-actor"; envelope_args=(--disjoint)
        /usr/libexec/p0/owner-access post-writer "$envelope"
    elif [[ $suite == localmail-sso ]]; then
        /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
        /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
        for actor in reader:reader outsider:visitor nonmember:excluded; do
            for kind in issuer mailbox; do /usr/libexec/p0/owner-access "sogo-oidc-${actor#*:}-$kind" "$dir/${actor%:*}-$kind"; done
        done
        envelope="$dir/envelope-actor"
        /usr/libexec/p0/owner-access localmail-alice "$envelope"
    else
        for pair in owner:alice reader:bob outsider:outsider; do
            /usr/libexec/p0/owner-access "localmail-${pair#*:}" "$dir/${pair%:*}-native"
        done
    fi
    cp "$site/inputs/sogo-ca.pem" "$dir/"
    check_envelope() {
        local ip
        ip=$(podman inspect --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-mail-data"}}{{.IPAddress}}{{end}}' p0v3-vm-mail)
        python3 -IB "$CREDENTIALS_DIRECTORY/p0-mail-envelope-test" "$ip" "$site/inputs/mail-ca.pem" "$envelope" "${envelope_args[@]}" > "$dir/envelope-result"
        if [[ $suite == localmail-sso && $shared == no && -f $CREDENTIALS_DIRECTORY/p0-native-delivery ]]; then
            # Separate opt-in scoped diagnostic only. The envelope control still never issues DATA.
            (
                local private_mail
                private_mail=$(mktemp -d /run/p0-native-mail.XXXXXXXX)
                trap 'rm -rf "$private_mail"' EXIT
                /usr/libexec/p0/owner-access localmail-bob "$private_mail/reader"
                /usr/libexec/p0/owner-access localmail-outsider "$private_mail/visitor"
                local phase
                phase=$(python3 -IB "$CREDENTIALS_DIRECTORY/p0-native-delivery" "$ip" "$site/inputs/mail-ca.pem" "$envelope" "$private_mail" 2>&1 >> "$dir/envelope-result") || {
                    [[ $phase =~ ^(input|baseline|submit|receipt|queued|unread|exclusion)-[a-z]{1,20}-[0-9]{1,4}$ ]] || phase=unknown
                    echo "FAILED p0-mail-$phase" >&3; exit 1
                }
            )
        fi
        if [[ $suite == localmail-sso ]]; then rm -f -- "$envelope"; fi
    }
elif [[ $suite == sogo-sso ]]; then
    if [[ $shared == yes ]]; then
        actors=(owner:writer outsider:guest nonmember:draftdenied)
    else
        /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
        /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
        actors=(outsider:visitor nonmember:excluded)
    fi
    for actor in "${actors[@]}"; do
        for kind in issuer mailbox; do /usr/libexec/p0/owner-access "sogo-oidc-${actor#*:}-$kind" "$dir/${actor%:*}-$kind"; done
    done
    cp "$site/inputs/sogo-ca.pem" "$dir/"
elif [[ $suite == sogo ]]; then
    for role in owner outsider; do /usr/libexec/p0/owner-access "sogo-$role" "$dir/$role-native"; done
    cp "$site/inputs/sogo-ca.pem" "$dir/"
elif [[ $suite == forgejo-sso ]]; then : # Shared Forgejo handoff below.
elif [[ $suite == forgejo || $suite == forgejo-direct ]]; then
    for role in owner collaborator nonmember; do
        /usr/libexec/p0/owner-access "forgejo-$role-initial" "$dir/$role-initial"
    done
elif [[ $suite == erpnext || $suite == erpnext-direct || $suite == erpnext-sso ]]; then
    erp_kinds=()
    if [[ $suite != erpnext-sso ]]; then
        erp_kinds+=(native)
        /usr/libexec/p0/owner-access erpnext "$dir/owner-native"
    fi
    if [[ $suite != erpnext-direct ]]; then
        erp_kinds+=(issuer mailbox)
        if [[ $variant == desk-customer-writer ]]; then
            for kind in issuer mailbox; do /usr/libexec/p0/owner-access "erp-writer-$kind" "$dir/owner-$kind"; done
        else
            /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
            /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
        fi
    fi
    if [[ $suite != erpnext ]]; then
        owner=$(/usr/libexec/p0/site-commission value "$site" owner-login)
        address=$(/usr/libexec/p0/site-commission value "$site" owner-email)
        backend_image=$(podman inspect --format '{{.Image}}' p0v3-vm-backend)
        if [[ ${backend_image#sha256:} == f86b255a903e6936dca15b7c87e5442a36556f366a66c322a177ae28b1cc87bc && $address == "$owner@p0.invalid" ]]; then
            native_address="$owner@p0.home.arpa"
        else
            native_address=$address
        fi
        python3 -IB - "$site/volumes/erp-sites" "$owner" "$address" "$native_address" "$dir" "$suite" "$variant" <<'PY'
import hashlib, json, re, sys, uuid
from pathlib import Path
sites, owner, policy, expected, handoff, suite, variant = sys.argv[1:]
root = Path(sites)
source = (root / '.erp-native-site-install-receipt.json').read_bytes()
receipt = json.loads(source)
cutover = json.loads((root / '.erp-maria-cutover-result.json').read_bytes())
if (not re.fullmatch(r'[a-z0-9][a-z0-9-]*@p0\.(?:invalid|home\.arpa)', expected) or
    receipt['ownerUser'] != owner or receipt['ownerEmail'] != expected or
    cutover['nativeSourceReceiptSha256'] != hashlib.sha256(source).hexdigest()):
    raise SystemExit('ERP native owner receipt does not match the commissioned fixture')
if suite == 'erpnext-direct':
    path = Path(handoff) / 'owner-native'
    record = path.read_text('ascii')
    match = re.fullmatch(r'login=([^\n]+)\ninitial-password=([a-f0-9]{64})\n', record)
    if not match or match[1] != policy:
        raise SystemExit('ERP native fixture handoff does not match the policy')
    path.write_text(f'login={expected}\ninitial-password={match[2]}\n', 'ascii')
else:
    if variant == 'desk-customer-writer':
        assert suite == 'erpnext-sso'
        site = root.parent.parent
        links = json.loads((root.parent/'erp-config/p0-desk-links.json').read_bytes())
        domain = Path('/usr/share/p0/domain.json')
        issuer = 'https://auth.p0.home.arpa/realms/p0v3'
        if domain.exists():
            profile = json.loads(domain.read_bytes())
            assert profile['profile']=='datamancy-sso-v1' and profile['issuer']=='https://auth.datamancy.net/realms/p0v3'
            issuer = profile['issuer']
        assert links['issuer'] == issuer
        actors = json.loads((site/'inputs/identity-realm.json').read_bytes())['users']
        roster = {u['username']:str(uuid.UUID(u['id'])) for u in actors}
        admitted = {roster[owner]:expected, roster['deskwriter']:'deskwriter@p0.home.arpa', roster['deskvisitor']:'deskvisitor@p0.home.arpa'}
        assert len(admitted)==3 and {sub:v['name'] for sub,v in links['users'].items()} == admitted
        assert all(isinstance(v['creation'], str) and v['creation'] for v in links['users'].values())
        expected = admitted[roster['deskwriter']]
    (Path(handoff) / 'erp-owner-name').write_text(expected + '\n', 'ascii')
PY
    fi
    login=$(/usr/libexec/p0/site-commission value "$site" erp-restricted)
    for kind in "${erp_kinds[@]}"; do
        f=$site/site-render/slots/erp-restricted-$kind
        [[ -f $f && ! -L $f && $(stat -c '%u:%g:%a:%h:%s' "$f") == 0:0:400:1:32 ]]
        user=$login; if [[ $kind != issuer ]]; then user+=@p0.home.arpa; fi
        { printf 'login=%s\ninitial-password=' "$user"; od -An -v -tx1 "$f" | tr -d '[:space:]'; echo; } > "$dir/outsider-$kind"
    done
elif [[ $suite == jupyter-notebook-sso ]]; then
    [[ $variant == hub-notebook ]]
    for kind in issuer mailbox; do
        /usr/libexec/p0/owner-access "hub-notelab-$kind" "$dir/member-a-$kind"
        /usr/libexec/p0/owner-access "hub-notevisitor-$kind" "$dir/outsider-$kind"
    done
elif [[ $suite == jupyterhub || $suite == jupyterhub-direct || $suite == jupyterhub-sso ]]; then
    case $suite in jupyterhub) hub_kinds=(native issuer mailbox);; jupyterhub-sso) hub_kinds=(issuer mailbox);; *) hub_kinds=(native);; esac
    for pair in member-a:alice member-b:bob outsider:outsider; do for kind in "${hub_kinds[@]}"; do
        /usr/libexec/p0/owner-access "hub-${pair#*:}-$kind" "$dir/${pair%:*}-$kind"
    done; done
    if [[ $suite == jupyterhub-sso ]]; then
        python3 -IB - "$site/inputs/identity-realm.json" "$site/inputs/jupyterhub-hub-settings.json" > "$dir/hub-subject" <<'PY'
import json,sys,uuid
realm,settings=(json.load(open(p)) for p in sys.argv[1:]); sub=settings['hubOidc']['subjects']['alice']
u,=[u for u in realm['users'] if u['id']==sub]; assert u['clientRoles']=={'account':['view-profile']} and u['groups']==[]
print(str(uuid.UUID(sub)))
PY
    fi
elif [[ $suite == grafana || $suite == grafana-direct || $suite == grafana-sso ]]; then
    if [[ $suite == grafana-sso ]]; then
        if [[ $variant == dash-excluded ]]; then
            for kind in issuer mailbox; do /usr/libexec/p0/owner-access "grafana-excluded-$kind" "$dir/outsider-$kind"; done
        else
            /usr/libexec/p0/owner-access keycloak "$dir/outsider-issuer"
            /usr/libexec/p0/owner-access mail "$dir/outsider-mailbox"
        fi
        python3 -IB - "$site/inputs/identity-realm.json" "$variant" > "$dir/grafana-subs" <<'PY'
import json,sys,uuid
users=json.load(open(sys.argv[1]))['users']; subs={}
denied=('dashdenied',[]) if sys.argv[2]=='dash-excluded' else ('labowner',['/operators','/users'])
for name,groups in [('dashmaint',['/grafana-editors']),('dashviewer',['/grafana-viewers']),denied]:
    u,=[u for u in users if u['username']==name]; assert sorted(u['groups'])==groups; subs[name]=str(uuid.UUID(u['id']))
assert len(set(subs.values()))==3; print(json.dumps(subs))
PY
    else
        # Only native and historical sites use the shipped personal-account helper.
        hash=$(sha256sum "$site/commission.policy" | cut -c1-64)
        /usr/libexec/p0/grafana-people first-use "$hash" > "$dir/.people"
        mapfile -t people < "$dir/.people"; rm "$dir/.people"; [[ ${#people[@]} == 10 ]]
        if [[ $suite == grafana-direct && $shared == no && -f $CREDENTIALS_DIRECTORY/p0-dashboard-grants ]]; then
            python3 -IB "$CREDENTIALS_DIRECTORY/p0-dashboard-grants" > "$dir/dashboard-grants" || {
                case $? in
                    21) phase='read';; 22) phase=issue;; 23) phase=retire;;
                    24) phase=inspect;; 25) phase=io;; *) phase=validation;;
                esac
                echo "FAILED p0-dashboard-$phase" >&3; exit 1
            }
        fi
    fi
    for i in 0 1; do
        if [[ $i == 0 ]]; then role=maintainer; actor=owner; else role=viewer; actor=reader; fi
        login=$(/usr/libexec/p0/site-commission value "$site" "grafana-$role")
        if [[ $suite != grafana-sso ]]; then
            [[ ${people[5*i]} == "$login" && ${people[5*i+4]} =~ ^[a-f0-9]{64}$ ]]
            printf 'login=%s\ninitial-password=%s\n' "$login" "${people[5*i+4]}" > "$dir/$actor-native"
        fi
        [[ $suite != grafana-direct ]] || continue
        for kind in issuer mailbox; do
            f=$site/site-render/slots/grafana-$role-$kind
            [[ -f $f && ! -L $f && $(stat -c '%u:%g:%a:%h:%s' "$f") == 0:0:400:1:32 ]]
            user=$login; if [[ $kind == mailbox ]]; then user+=@p0.home.arpa; fi
            { printf 'login=%s\ninitial-password=' "$user"; od -An -v -tx1 "$f" | tr -d '[:space:]'; echo; } > "$dir/$actor-$kind"
        done
    done
elif [[ $variant == op-* ]]; then
    # Role file names are the scoped client's interface; neither file carries the site owner.
    for kind in issuer mailbox; do
        /usr/libexec/p0/owner-access "$variant-operator-$kind" "$dir/owner-$kind"
        /usr/libexec/p0/owner-access "$variant-denied-$kind" "$dir/outsider-$kind"
    done
elif [[ $suite == prometheus || $suite == node-exporter-sso || $suite == alertmanager || $suite == crowdsec || $suite == kopia-sso ]]; then
    /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
    /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
    roster=$suite; if [[ $suite == node-exporter-sso || $suite == crowdsec || $suite == kopia-sso ]]; then roster=prometheus; fi
    for kind in issuer mailbox; do /usr/libexec/p0/owner-access "$roster-excluded-$kind" "$dir/outsider-$kind"; done
elif [[ $suite == donetick || $suite == donetick-direct || $suite == donetick-sso ]]; then
    kinds=()
    if [[ $suite != donetick-sso ]]; then
        /usr/libexec/p0/owner-access donetick "$dir/owner-native"; kinds+=(native)
    fi
    if [[ $suite != donetick-direct ]]; then
        if [[ $variant == chore-circle-lead ]]; then
            for kind in issuer mailbox; do /usr/libexec/p0/owner-access "chore-lead-$kind" "$dir/owner-$kind"; done
        else
            /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
            /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
        fi
        kinds+=(issuer mailbox)
    fi
    for pair in reader:assignee outsider:visitor; do for kind in "${kinds[@]}"; do
        /usr/libexec/p0/owner-access "chore-${pair#*:}-$kind" "$dir/${pair%:*}-$kind"
    done; done
elif [[ $suite == firefly-sso ]]; then
    case $variant in
        original) cast=finance; principal=ledgerwriter;;
        finance-importer) cast=importer; principal=importwriter;;
        *) exit 1;;
    esac
    for actor in owner:member outsider:peer nonmember:excluded; do
        for kind in issuer mailbox; do /usr/libexec/p0/owner-access "$cast-${actor#*:}-$kind" "$dir/${actor%:*}-$kind"; done
    done
    python3 -IB - "$site/inputs/identity-realm.json" "$principal" > "$dir/finance-sub" <<'PY'
import json,sys,uuid
u, = [u for u in json.load(open(sys.argv[1]))['users'] if u['username']==sys.argv[2] and u['groups']==['/users']]
print(uuid.UUID(u['id']))
PY
    cp "$site/inputs/finance-ingress-ca.pem" "$dir/"
elif [[ $suite == firefly-direct ]]; then
    # Browser roles are ledger owner/peer, never the global Firefly owner.
    /usr/libexec/p0/owner-access finance-member-native "$dir/owner-native"
    /usr/libexec/p0/owner-access finance-peer-native "$dir/outsider-native"
    cp "$site/inputs/finance-ingress-ca.pem" "$dir/"
elif [[ $suite == firefly ]]; then
    /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
    /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
    cp "$site/inputs/finance-ingress-ca.pem" "$dir/"
    for kind in issuer mailbox; do /usr/libexec/p0/owner-access "finance-peer-$kind" "$dir/outsider-$kind"; done
elif [[ $suite == searxng ]]; then
    if [[ $shared == no && -f $CREDENTIALS_DIRECTORY/p0-search-grants ]]; then
        if [[ -f $CREDENTIALS_DIRECTORY/p0-workplace-peer ]]; then
            [[ -c /dev/virtio-ports/net.p0.search-grants ]]
            paired_search=yes
        else
            phase=$(python3 -IB "$CREDENTIALS_DIRECTORY/p0-search-grants" 2>&1 > "$dir/search-grants") || {
                case $phase in registration|exchange|lifetime|identity|expiry|audience|membership|tls|io|schema|validation) ;;
                    *) phase=unknown;; esac
                echo "FAILED p0-search-grants-$phase" >&3; exit 1
            }
        fi
    fi
    for kind in issuer mailbox; do
        /usr/libexec/p0/owner-access "search-reader-$kind" "$dir/reader-$kind"
        /usr/libexec/p0/owner-access "search-excluded-$kind" "$dir/outsider-$kind"
    done
elif [[ $suite == wiki-direct ]]; then
    for actor in member-a:alice member-b:bob nonmember:visitor; do
        /usr/libexec/p0/owner-access "wiki-native-${actor#*:}" "$dir/${actor%:*}-native"
    done
    cp "$site/inputs/wikijs-ca.pem" "$dir/"
elif [[ $suite == wikijs ]]; then
    for role in member-a member-b nonmember; do
        /usr/libexec/p0/owner-access "wiki-$role-password" "$dir/$role-issuer"
        /usr/libexec/p0/owner-access "wiki-$role-reader" "$dir/$role-mailbox"
    done
elif [[ $suite == homeassistant-direct ]]; then
    # Stock first-owner onboarding.
    systemctl is-active --quiet p0v3-vm-homeassistant.service
elif [[ $suite == homeassistant-sso ]]; then
    if [[ -n $ha_handoff ]]; then ha_handoff=97; fi
    cast=original
    case $variant in
        home-web|home-phone) cast=${variant#home-}; pairs=("owner:$cast-observer" "reader:$cast-resident" "outsider:$cast-excluded");;
        original)
            /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
            /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
            pairs=(reader:resident outsider:excluded);;
        *) exit 1;;
    esac
    for pair in "${pairs[@]}"; do
        role=${pair#*:}; login=$(/usr/libexec/p0/site-commission value "$site" "home-$role")
        for kind in issuer mailbox; do
            f=$site/site-render/slots/home-$role-$kind
            [[ -f $f && ! -L $f && $(stat -c '%u:%g:%a:%h:%s' "$f") == 0:0:400:1:32 ]]
            who=$login; [[ $kind != mailbox ]] || who+=@p0.home.arpa
            { printf 'login=%s\ninitial-password=' "$who"; od -An -v -tx1 "$f" | tr -d '[:space:]'; echo; } > "$dir/${pair%:*}-$kind"
        done
    done
    # Export public IDs only; the browser must identify these exact native users after sign-in.
    ha_ids_failed() {
        if [[ $shared == no ]]; then printf 'FAILED p0-home-ids\n' >&3; fi
        exit 94
    }
    python3 -IB - "$site" "$cast" > "$dir/home-ids" <<'PY' || ha_ids_failed
import hashlib,json,pathlib,re,sys,uuid
s=pathlib.Path(sys.argv[1]); users=json.loads((s/'inputs/identity-realm.json').read_bytes())['users']; auth=json.loads((s/'volumes/homeassistant-config/.storage/auth').read_bytes())['data']; out={}
cast=sys.argv[2]; assert cast in ('original','web','phone')
# Select the expected issuer from the immutable image profile, not the credential being checked.
domain=pathlib.Path('/usr/share/p0/domain.json')
issuer='https://auth.p0.home.arpa/realms/p0v3'
if domain.exists():
    profile=json.loads(domain.read_bytes())
    assert profile['profile']=='datamancy-sso-v1' and profile['issuer']=='https://auth.datamancy.net/realms/p0v3'
    issuer=profile['issuer']
roles = [('labowner','owner','House owner','system-admin'),('homeresident','reader','House resident','system-users'),('homeexcluded','outsider',None,None)] if cast=='original' else [
    (f'home{cast}observer','owner',f'House {cast} observer','system-users'),
    (f'home{cast}resident','reader',f'House {cast} resident','system-users'),
    (f'home{cast}excluded','outsider',None,None)]
for name,role,title,group in roles:
    u,=[v for v in users if v['username']==name]; sub=str(uuid.UUID(u['id'])); key=hashlib.sha256(f'{issuer}.{sub}'.encode('ascii')).hexdigest(); out[role]={'sub':sub}
    matches=[v for v in auth['credentials'] if v['auth_provider_type']=='auth_oidc' and v['auth_provider_id']=='default' and v['data']=={'sub':key}]
    if title is None:
        assert not matches; continue
    cred,=matches; h,=[v for v in auth['users'] if v['id']==cred['user_id']]; assert h['name']==title and h['group_ids']==[group] and h['is_owner']==(group=='system-admin') and h['is_active'] and not h['system_generated'] and re.fullmatch('[0-9a-f]{32}', h['id']); out[role]['id']=h['id']
    assert [c for c in auth['credentials'] if c['user_id']==h['id']]==[cred]
assert len({v['sub'] for v in out.values()})==3; print(json.dumps(out))
PY
elif [[ $suite == homeassistant ]]; then
    /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
    /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
elif [[ $suite == ntfy ]]; then
    for role in subscriber visitor; do
        for kind in issuer token mailbox; do
            /usr/libexec/p0/owner-access "ntfy-$role-$kind" "$dir/$role-$kind"
        done
    done
    /usr/libexec/p0/ntfy-original install-publisher "$site" "$dir/publisher"
elif [[ $suite == element-direct ]]; then
    # Only on this freshly booted, disposable issuer-free image. Use MAS's shipped
    # provisioning CLI (no SQL writes, token issuance or privileged client sessions).
    for pair in member-a:chatalice member-b:chatbob nonmember:chatvisitor; do
        user=${pair#*:}; pass=$(od -An -tx1 -v -N32 /dev/urandom | tr -d '[:space:]')
        podman exec --user 65532 p0v3-vm-mas /usr/local/bin/mas-cli -c /run/secrets/mas.yaml manage register-user --yes --no-admin --password "$pass" "$user" >/dev/null 2>&1
        printf 'login=%s\ninitial-password=%s\n' "$user" "$pass" > "$dir/${pair%:*}-native"
    done
    count=$(podman exec --user 999 p0v3-vm-postgres psql -XqAt -U postgres -d mas -c "SELECT COUNT(*) FROM users WHERE username IN ('chatalice','chatbob','chatvisitor') AND NOT can_request_admin")
    [[ $count == 3 ]]
elif [[ $suite == element ]]; then
    if [[ $1 == element-sso ]]; then
        # Only the public UUID leaves the guest; never export the realm file.
        python3 -IB -c 'import json,sys,uuid; u,=[u for u in json.load(open(sys.argv[1]))["users"] if u["username"]==sys.argv[2] and u["groups"]==[]]; print(uuid.UUID(u["id"]))' "$site/inputs/identity-realm.json" "$member_a" > "$dir/element-sub"
    fi
    for role in member-a member-b nonmember; do
        for kind in issuer mailbox; do
            /usr/libexec/p0/owner-access "$chat_prefix-$role-$kind" "$dir/$role-$kind"
        done
    done
else
case $suite in onlyoffice-direct|seafile-direct) kinds=(native);; onlyoffice-sso|seafile-sso) kinds=(issuer mailbox);; *) kinds=(issuer mailbox native);; esac
for role in owner reader outsider; do
    for kind in "${kinds[@]}"; do
        service=seafile-$role-$kind
        case $variant in
            files-web|files-phone|office-files)
                [[ $kind == issuer || $kind == mailbox ]]
                actor=$role; if [[ $role == owner ]]; then actor=writer; fi
                case $variant in files-web) prefix=seafile;; files-phone) prefix='files-phone';; office-files) prefix=office;; esac
                service=$prefix-$actor-$kind;;
            original) if [[ $role == owner ]]; then case $kind in issuer) service=keycloak;; mailbox) service=mail;; native) service=seafile;; esac; fi;;
            *) exit 1;;
        esac
        /usr/libexec/p0/owner-access "$service" "$dir/$role-$kind"
    done
done
cp "$site/inputs/seafile-ca.pem" "$dir/"
if [[ $suite == onlyoffice || $suite == onlyoffice-direct || $suite == onlyoffice-sso ]]; then cp "$site/inputs/onlyoffice-office-ca.pem" "$dir/"; fi
fi
if [[ -n $ha_handoff ]]; then ha_handoff=98; fi
if [[ $suite == forgejo-sso || $review_pair == yes ]]; then
    prefix=''
    if [[ $review_pair == yes ]]; then prefix=fj-; fi
    for actor in owner:fjowner reader:fjcollab outsider:fjvisitor nonmember:fjexcluded; do
        for kind in issuer mailbox; do /usr/libexec/p0/owner-access "forgejo-${actor#*:}-$kind" "$dir/$prefix${actor%:*}-$kind"; done
    done
    python3 -IB - "$site/inputs/identity-realm.json" > "$dir/forgejo-subs" <<'PY'
import json,sys,uuid
users=json.load(open(sys.argv[1]))['users']; result={}
for who in ('fjowner','fjcollab','fjvisitor','fjexcluded'):
    u,=[u for u in users if u['username']==who]; assert u['groups']==([] if who=='fjexcluded' else ['/developers']); result[who]=str(uuid.UUID(u['id']))
assert len(set(result.values()))==4; print(json.dumps(result))
PY
fi
if [[ $mail == yes ]]; then cp "$site"/inputs/{identity,mail}-ca.pem "$dir/"; fi
if [[ $1 == donetick-stock ]]; then
    # Observe the serving origin and this commissioned disk's identity. Never import a CA.
    awk '$1=="public_host:" && NF==2 {print $2; count++} END {if(count!=1) exit 1}' "$site/inputs/donetick-selfhosted.yaml" > "$dir/chore-origin"
    site_id=$(<"$site/site-id")
    [[ $site_id =~ ^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$ ]]
    printf '%s\n' "$site_id" > "$dir/chore-site-id"
else cp "$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt" "$dir/edge-ca.pem"; fi
if [[ $shared == yes ]]; then
    # Reserve the entire immutable roster before fixture-side actions or any ITEM.
    owner=$(/usr/libexec/p0/site-commission value "$site" owner-login)
    if python3 -IB "$CREDENTIALS_DIRECTORY/p0-full-actor-check" "$site/inputs/identity-realm.json" "$dir" "${P0_FULL_CLAIMS:?}" "$owner" "${P0_FULL_ROLES:?}"; then :; else
        result=$?
        if [[ -n $ha_handoff && $result == 1 ]]; then exit 98; fi
        exit "$result"
    fi
fi
case $suite in jellyfin|jellyfin-direct|jellyfin-sso) seed_jellyfin_media;; localmail*) check_envelope;; esac
if [[ $suite == grafana && ${2:-} == metrics ]]; then
    # First let the actual exporter publish a baseline. The new container isn't a
    # graph process, doesn't expose /metrics, and is removed without a reload.
    for ((i=0; i<30; i++)); do [[ -s /run/p0-metrics/guest.prom ]] && break; sleep 2; done
    test -s /run/p0-metrics/guest.prom
    name=load-check-$(</proc/sys/kernel/random/uuid)
    image=$(podman inspect --format '{{.Image}}' p0v3-vm-caddy)
    podman run -d --rm --pull=never --network=none --cap-drop=all --read-only --user=65534 --name "$name" --entrypoint /bin/sleep "$image" 150 >/dev/null
    { echo "$name"; getconf _NPROCESSORS_ONLN; awk '/^MemTotal:/{print $2}' /proc/meminfo; podman ps --format '{{.Names}}' | sort; } > "$dir/metrics-baseline"
fi
if [[ $suite == kopia-sso ]]; then
    # Fixture only: the separate native custodian provisions and arms a synthetic
    # snapshot. The request actor never reads the repository password or source.
    custody=/run/p0-kopia-custody
    verified=/run/p0-kopia-op/verified
    [[ ! -e $verified && ! -L $verified ]]
    repo=$site/volumes/kopia-repository
    stage=$site/kopia-staging
    mkdir -m 0700 "$custody"
    trap 'rm -rf -- "$custody" "$dir"' EXIT
    { od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]'; echo; } > "$custody/password"
    chmod 0400 "$custody/password"
    kt() { /usr/libexec/p0/kopia-task "$@" < "$custody/password" > /dev/null; }
    snap() {
        /usr/libexec/p0/kopia-task list < "$custody/password" | python3 -IB -c '
import json,re,sys
v,=json.load(sys.stdin); assert v["source"]["path"]=="/export"; o=v["rootEntry"]["obj"]; assert re.fullmatch("[a-z0-9]{20,100}",o); print(o)'
    }
    repo_pin() {
        (cd "$repo"; [[ -z $(find . ! -type d ! -type f -print -quit) ]]
            find . -printf '%m %U %G %p\n' | LC_ALL=C sort
            find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum) | sha256sum | cut -d ' ' -f1
    }
    kt init
    install -d -m 0700 -o 10000 -g 10000 "$stage/export"
    printf 'Disposable Kopia commissioning sample: %s\n' "$(</proc/sys/kernel/random/uuid)" > "$stage/export/source"
    chown 10000:10000 "$stage/export/source"
    kt snapshot export
    rm "$stage/export/source"; rmdir "$stage/export"
    kopia_before=$(repo_pin); kopia_object=$(snap)
    [[ $(repo_pin) == "$kopia_before" ]]
fi
if [[ $shared == yes ]]; then
    # Check every path before emitting the first byte, not just on receipt.
    (export LC_ALL=C; shopt -s dotglob nullglob; cd "$dir"; files=(*); IFS=,
     [[ ${files[*]} == "${P0_FULL_ITEMS:?}" ]]
     for f in "${files[@]}"; do [[ -f $f && ! -L $f ]]; done)
fi
if [[ -n $ha_handoff ]]; then ha_handoff=99; fi
if [[ $suite == searxng && -c /dev/virtio-ports/net.p0.workplace-cases ]]; then
    cp "$site/inputs/"{sogo,seafile,finance-ingress}-ca.pem "$dir/"
fi
for file in "$dir"/*; do printf 'ITEM %s ' "${file##*/}" >&3; base64 -w0 "$file" >&3; echo >&3; done
if [[ $suite == planka-sso && $shared == yes ]]; then board_since=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ); fi
echo READY >&3
if [[ ${paired_search:-no} == yes && $suite == searxng && $shared == no ]]; then
    python3 -IB "$CREDENTIALS_DIRECTORY/p0-search-grants" --paired </dev/null >/dev/null 2>&1 3>&-
    if [[ -c /dev/virtio-ports/net.p0.workplace-cases ]]; then
        exec 3<>/dev/virtio-ports/net.p0.workplace-cases
        /bin/bash "$CREDENTIALS_DIRECTORY/p0-workplace-cases" "$0"
        exit 0
    fi
fi
ha_handoff=
if [[ $suite == planka-sso && $shared == yes ]]; then
    # Local FD 3 is duplex; the UART needs a separate read descriptor.
    if [[ ${P0_CA_TRANSPORT:-} == local && ${P0_LINKED_OBSERVER:-} == 1 ]]; then IFS= read -r finished <&3
    elif [[ ${P0_CA_TRANSPORT:-} == local ]]; then IFS= read -r -t 640 finished <&3
    else IFS= read -r -t 640 finished </dev/ttyS1; fi
    [[ $finished == 'done' ]]
    # Only the first fixed refusal category can cross the wire. No log line,
    # user identity, callback query, or issuer response is exported.
    board_result=$(timeout 5 podman logs --since "$board_since" --tail 80 p0v3-vm-planka 2>&1 | awk '
        /^BOARD-OIDC callback (authority|cookie|state|transaction|code)$/ {if (!first) first="callback-" $3}
        /^BOARD-OIDC issuer [A-Za-z0-9_-]+$/ {if (!first) first="issuer"}
        /^BOARD-OIDC (binding-query [A-Za-z0-9_-]+|callback unbound-subject)$/ {if (!first) first="binding"}
        /^BOARD-OIDC (account-read [A-Za-z0-9_-]+|callback native-account)$/ {if (!first) first="account"}
        /^BOARD-OIDC native-session [A-Za-z0-9_-]+$/ {if (!first) first="session"}
        /^BOARD-OIDC (native-notice [A-Za-z0-9_-]+|callback native-notice)$/ {if (!first) first="notice"}
        END {if (first) print first}' || :)
    if [[ -n $board_result ]]; then printf 'BOARD-SETUP %s\n' "$board_result" >&3; fi
    exit 0
fi
if [[ $suite == onlyoffice-* && ${2:-} == trace ]]; then
    # Keep native server output inside the disposable guest. In particular,
    # errors can include signed download URLs and must never be copied out.
    previous_ledger=''
    for ((i=0;i<190;i++)); do
        if ((i % 5 == 0)); then
            summary=$(podman exec -i p0v3-vm-seafile-backend python3 -IB - 2>/dev/null <<'PY' || :
import runpy
from contextlib import closing
ledger = runpy.run_path('/run/secrets/office_callback_guard.py')['CallbackLedger']()
with closing(ledger.connect()) as db, db.cursor() as cur:
    cur.execute('START TRANSACTION READ ONLY')
    cur.execute('SELECT state, count(*) FROM p0_office_callbacks GROUP BY state')
    states = dict(cur.fetchall())
    print('pending-%d done-%d' % tuple(min(999, states.get(k, 0)) for k in ('pending', 'done')))
PY
            )
            if [[ $summary =~ ^pending-[0-9]{1,3}\ done-[0-9]{1,3}$ && $summary != "$previous_ledger" ]]; then
                printf 'OFFICE-OBS ledger %s\n' "$summary" >&3
                previous_ledger=$summary
            fi
        fi
        ds=$(podman logs --tail 100 p0v3-vm-onlyoffice-docservice 2>&1 || :)
        files_logs=$(podman logs --tail 100 p0v3-vm-seafile-backend 2>&1 || :)
        for pair in 'callback 403:callback:denied' 'status code 403:callback:denied' 'status code 502:callback:native-refusal' 'status code 503:callback:unavailable' 'unable to verify:tls:chain-refused' 'self signed certificate:tls:chain-refused' 'hostname mismatch:tls:hostname-refused' 'error download:storage:download-refused' 'download failed:storage:download-refused' 'font_selection:converter:font-selection' 'spawn:converter:spawn-error' 'error convert:converter:conversion-error' 'no such file:converter:missing-file'; do
            pattern=${pair%%:*}; category=${pair#*:}
            if grep -Fiq -- "$pattern" <<< "$ds" && [[ ! -e $dir/office-${category//:/-} ]]; then
                touch "$dir/office-${category//:/-}"
                printf 'OFFICE-OBS %s\n' "${category/:/ }" >&3
            fi
        done
        for category in download-origin download-transport download-status fileserver-access fileserver-transport native-signature native-key fileserver-update-status converter-save-error refused-join refused-save refused-save-error refused-close refused-force-save refused-force-save-error; do
            if grep -Fxq -- "office-native-$category" <<< "$files_logs" && [[ ! -e $dir/office-native-$category ]]; then
                touch "$dir/office-native-$category"
                printf 'OFFICE-OBS callback %s\n' "$category" >&3
            fi
        done
        if grep -F '/onlyoffice/editor-callback/' <<< "$files_logs" | grep -Eq '(^|[[:space:]])403([[:space:]]|$)' && [[ ! -e $dir/office-files-denied ]]; then
            touch "$dir/office-files-denied"
            printf 'OFFICE-OBS callback files-denied\n' >&3
        fi
        sleep 2
    done
    exit 0
fi
if [[ $suite == planka-sso && ${2:-} == trace ]]; then
    for ((i=0;i<180;i++)); do
        seen=$(podman logs --tail 60 p0v3-vm-planka 2>&1 | grep -E '^BOARD-OIDC [A-Za-z0-9 -]{1,120}$' | tail -1 || :)
        if [[ -n $seen ]]; then printf '%s\n' "$seen" >&3; break; fi
        sleep 1
    done
    exit 0
fi
if [[ $suite == mastodon-* && ${2:-} == stock-phone-trace ]]; then
    # Passive native Rails observations for the disposable phone. No headers,
    # bodies, params, grant codes, redirect URLs, or raw journal leave the VM.
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    declare -A seen_phone=()
    for ((i=0;i<192;i++)); do
        while IFS=' ' read -r kind status; do
            [[ $kind =~ ^(authorize|token|verify|home)$ && $status =~ ^[1-5][0-9]{2}$ ]] || continue
            key=$kind-$status
            if [[ ! ${seen_phone[$key]+set} && ${#seen_phone[@]} -lt 32 ]]; then
                seen_phone[$key]=1
                printf 'SOCIAL-PHONE %s %s\n' "$kind" "$status" >&3
            fi
        done < <(podman logs --since "$since" --tail 120 p0v3-vm-mastodon 2>&1 | awk '
            # Rails TaggedLogging prepends a request tag to the Lograge fields.
            {
                for (m=1;m<NF;m++) if ($m ~ /^method=(GET|POST)$/ && $(m+1) ~ /^path=/) break
                kind=""; status=""
                if ($m=="method=POST" && $(m+1)=="path=/oauth/authorize") kind="authorize"
                if ($m=="method=POST" && $(m+1)=="path=/oauth/token") kind="token"
                if ($m=="method=GET" && $(m+1)=="path=/api/v1/accounts/verify_credentials") kind="verify"
                if ($m=="method=GET" && $(m+1)=="path=/api/v1/timelines/home") kind="home"
                for (i=m+2;i<=NF;i++) if ($i ~ /^status=[1-5][0-9][0-9]$/) status=substr($i,8)
                if (kind!="" && status!="") print kind, status
            }' || :)
        sleep 4
    done
    exit 0
fi
if [[ $suite == mastodon-direct && ${2:-} == trace ]]; then
    podman exec -i p0v3-vm-mastodon bin/rails runner - 2>/dev/null <<'RB' | grep -E '^SOCIAL-ERROR native-feed[A-Za-z -]{1,170}$' >&3 || :
account = Account.find_local('labowner')
begin
  raise 'missing test account' unless account&.user&.functional?
  HomeFeed.new(account).async_refresh.status
  puts 'SOCIAL-ERROR native-feed-ok'
rescue StandardError => e
  parts = [e, e.cause, e.cause&.cause].compact.map do |err|
    %w[ConnectionError CommandError CannotConnectError SocketError ProtocolError ReadTimeoutError EOFError ArgumentError].find { |k| err.class.name.end_with?(k) }
  end.compact
  kinds = ['unapproved native Mastodon Redis operation', 'reset by peer', 'connection refused', 'getaddrinfo', 'timed out', 'end of file', 'broken pipe', 'NOPERM', 'WRONGTYPE'].select do |k|
    [e, e.cause, e.cause&.cause].compact.any? { |err| err.message.downcase.include?(k.downcase) }
  end
  puts 'SOCIAL-ERROR native-feed ' + (parts + kinds).join(' ')
end
RB
fi
if [[ $suite == mastodon-* && ${2:-} == trace && $shared == no ]]; then
    for ((i=0;i<90;i++)); do
        info=$(podman logs --tail 100 p0v3-vm-mastodon 2>&1 || :)
        if [[ $suite == mastodon-sso ]] && ! grep -Eiq '500 Internal|status.{0,4}500' <<< "$info"; then
            sleep 2; continue
        fi
        bridge=$(podman logs --tail 100 p0v3-vm-mastodon-redis-bridge 2>&1 || :)
        causes=$(grep -E '^BRIDGE-DIAG (type|errno|reason|verb) [A-Za-z0-9 -]{1,72}$' <<< "$bridge" | tail -5 | paste -sd ' ' - || :)
        if grep -Eiq 'NoMethodError|NameError|ArgumentError|TypeError|LoadError|Redis(Client|::)|PG::|500 Internal|unknown command|ConnectionError|RuntimeError|status.{0,4}500' <<< "$info"; then
            kinds=(); for k in RedisClient CommandError ReadTimeoutError CannotConnectError ConnectionError ProtocolError ConnectionResetError 'connection refused' 'reset by peer' 'connection closed' 'broken pipe' 'end of file' 'timed out' 'execution expired' 'getaddrinfo' 'server closed' 'not connected' 'pool timeout' 'max number of clients' NOPERM NOSCRIPT WRONGTYPE 'unapproved native Mastodon Redis operation' 'unknown command' 'not allowed' NameError NoMethodError ArgumentError RuntimeError TypeError LoadError PostgreSQL 'PG::' Asset 'cannot load' 'not available' 'permission denied' 'Read-only file system' Webpacker Vite ErrorRecordNotFound 'undefined method'; do grep -Fiq "$k" <<< "$info" && kinds+=("$k") || :; done
            frames=$(grep -oE '\b(app|lib)/(controllers|services|models|helpers|views|mastodon)/[a-z_/.]{1,99}:[0-9]{1,5}' <<< "$info" | sort -u | head -6 | paste -sd ' ' - || :)
            printf 'SOCIAL-ERROR %s %s %s\n' "${kinds[*]}" "$frames" "$causes" >&3
            exit 0
        fi
        sleep 2
    done
    exit 0
fi
if [[ $suite == kopia-sso ]]; then
    for ((i=0;i<300;i++)); do [[ ! -s $verified ]] || break; sleep 1; done
    # The native verifier atomically renames its private result before serving
    # success. Verify ownership and reject a replacement during readback.
    witness() { stat -c '%u:%g:%a:%h:%s:%Y:%d:%i:%z' -- "$verified"; }
    original=$(witness)
    [[ -f $verified && ! -L $verified && $original =~ ^0:0:600:1:33:([1-9][0-9]{9}): ]]
    receipt=$(<"$verified")
    [[ $receipt =~ ^[a-f0-9]{32}$ && $(snap) == "$kopia_object" && $(repo_pin) == "$kopia_before" ]]
    [[ $(witness) == "$original" ]]
    pin=$(printf '%s\n' "$kopia_object" "$kopia_before" | sha256sum | cut -d ' ' -f1)
    printf 'KOPIA-VERIFIED %s %s\n' "$receipt" "$pin" >&3
    # Only the isolated, explicitly requested first-boot rehearsal can carry
    # the synthetic arming file into its two manual returning observations.
    if [[ ${P0_CA_TRANSPORT:-} == local && -f $CREDENTIALS_DIRECTORY/p0-ca-kopia-window ]]; then
        [[ $(<"$CREDENTIALS_DIRECTORY/p0-ca-kopia-window") == disposable-manual-v1 && $shared == yes ]]
        cmp -s /run/p0-ca-first-boot "$site/site-id"
        trap 'rm -rf -- "$dir"' EXIT
    fi
    exit 0
fi
if [[ $1 == forgejo-sso || $review_pair == yes ]]; then
    # Forgejo alone may create/update the user. Read only the commissioned sub's
    # native ID and last-login counter; the source config contains a secret and is never read.
    sub=$(python3 -IB -c 'import json,sys,uuid; print(uuid.UUID(json.load(open(sys.argv[1]))["fjcollab"]))' "$dir/forgejo-subs")
    [[ $sub =~ ^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$ ]]
    sql="SELECT u.id,u.last_login_unix FROM \"user\" u JOIN login_source s ON s.id=u.login_source WHERE s.name='p0' AND s.is_active AND u.login_name='$sub' AND u.name='$sub' AND u.is_active AND NOT u.is_admin"
    first_id='' first_login=0
    for ((i=0;i<300;i++)); do
        seen=$(podman exec --user 999 -e PGOPTIONS=-cdefault_transaction_read_only=on p0v3-vm-postgres psql -XqAt -F: -v ON_ERROR_STOP=1 -U postgres -d forgejo -c "$sql")
        if [[ -n $seen ]]; then
            [[ $seen =~ ^([1-9][0-9]*):([0-9]+)$ ]]
            id=${BASH_REMATCH[1]}; login_at=${BASH_REMATCH[2]}
            if [[ -z $first_id && $login_at != 0 ]]; then first_id=$id; first_login=$login_at
            elif [[ -n $first_id ]]; then
                [[ $first_id == "$id" ]]
                if (( login_at > first_login )); then printf 'FORGEJO-RETURNED %s\n' "$id" >&3; break; fi
            fi
        fi
        sleep 2
    done
    (( i < 300 )) || exit 1
    if [[ $review_pair == no ]]; then exit 0; fi
fi
if [[ $1 == element-sso ]]; then
    # Read-only witness on the isolated local socket. MAS, not this fixture, must create the link.
    sql="SELECT l.subject FROM users u JOIN upstream_oauth_links l USING (user_id) WHERE u.username='$member_a' AND NOT u.can_request_admin AND l.upstream_oauth_provider_id='018bf6bf-045a-a575-ed2f-68e2441a15ea'"
    for ((i=0;i<150;i++)); do
        linked=$(podman exec --user 999 -e PGOPTIONS=-cdefault_transaction_read_only=on p0v3-vm-postgres psql -XqAt -v ON_ERROR_STOP=1 -U postgres -d mas -c "$sql")
        if [[ -n $linked ]]; then [[ $linked == "$(<"$dir/element-sub")" ]]; echo MAS-LINKED >&3; exit 0; fi
        sleep 3
    done
    exit 1
fi

#!/bin/bash
# Transient observer on a newly commissioned disposable VM only. No upstream listener or ACL is changed.
set -Eeuo pipefail
umask 077
exec 3>/dev/ttyS1
stty -F /dev/ttyS1 raw -echo
trap 'echo "FAILED line $LINENO" >&3' ERR
site=/var/lib/p0
check_deadline=$((SECONDS+750))
until systemctl is-active --quiet p0-appliance.service; do
    failed=$(systemctl --failed --no-legend --plain --no-pager | awk '/^p0/{print $1}')
    if [[ -n $failed ]]; then
        if [[ $1 == jellyfin-sso && $failed == *p0v3-vm-jellyfin.service* ]]; then
            logs=$(journalctl -b -u p0v3-vm-jellyfin.service --no-pager -o cat -n 100 || :)
            for category in 'container create' 'permission denied' 'health check' 'startup wizard' 'database' 'migration' 'No such file' 'segfault' 'read-only' 'plugin' 'exit code' 'timed out' 'ready'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-${category,,}"; fi
            done
        fi
        if [[ $1 == mastodon-sso && $failed == *p0v3-vm-sidekiq.service* ]]; then
            logs=$(journalctl -b -u p0v3-vm-sidekiq.service --no-pager -o cat -n 100 || :)
            for category in 'RedisClient' 'LoadError' 'ArgumentError' 'NameError' 'SyntaxError' 'openid' 'invalid' 'permission' 'unapproved native Mastodon Redis operation' 'unexpected' 'timeout' 'read-only'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-${category,,}"; fi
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
        fi
        if [[ $failed == *p0-vm-metrics.service* ]]; then
            logs=$(journalctl -b -u p0-vm-metrics.service --no-pager -o cat -n 80 || :)
            for category in 'unknown flag' 'template:' 'no such field' 'exit status' 'overflow' 'invalid character' 'missing Podman container name' 'statfs' 'no such file' 'permission denied' 'signal: killed' 'timeout' 'control group'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-$(tr -cs 'a-z' '-' <<< "$category" | tr -d '\n')"; fi
            done
        fi
        printf 'FAILED %s\n' "${failed//$'\n'/ }" >&3; exit 1
    fi
    if [[ $1 == seafile-sso ]] && ((SECONDS>=check_deadline)); then
        pending=$(systemctl list-jobs --no-legend --plain | awk '$2 ~ /^p0[-a-z0-9.]+$/ {print $2}' | head -20 | paste -sd ' ' -)
        failed="seafile-startup ${pending:-no-jobs}"
        for unit in p0v3-vm-seafile-backend.service p0v3-vm-seafile-files.service p0v3-vm-keycloak.service p0-site-prepare.service; do
            logs=$(journalctl -b -u "$unit" --no-pager -o cat -n 60 || :)
            for category in 'NameError' 'ImportError' 'ModuleNotFoundError' 'ImproperlyConfigured' 'KeyError' 'SyntaxError' 'failed' 'TLS' 'No such file' 'Invalid'; do
                if grep -Fiq -- "$category" <<< "$logs"; then failed+=" diag-${unit#p0v3-vm-}-${category// /-}"; fi
            done
        done
        printf 'FAILED %s\n' "$failed" >&3; exit 1
    fi
    sleep 2
done
suite=$1
if [[ $suite == donetick-stock ]]; then suite=donetick-direct; fi
if [[ $suite == element-sso ]]; then
    grep -Fq '"mode":"sso"' /usr/share/p0/auth-plan.json
    grep -Fq '"v3/element/r2":"application_sso"' /usr/share/p0/auth-plan.json
    grep -A1 -Fx 'passwords:' "$site/inputs/mas.yaml" | grep -Fxq '  enabled: false'
    suite=element
fi
case $suite in
    node-exporter-sso)
        grep -Fq '"v3/node-exporter/r2":"via:prometheus"' /usr/share/p0/auth-plan.json
        grep -Fq '"prometheus":"keycloak_gate"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" prometheus-roster) == enrolled ]]
        systemctl is-active --quiet p0v3-vm-node-exporter.service;;
    seafile|ntfy|element|forgejo|prometheus|grafana|alertmanager) [[ $(/usr/libexec/p0/site-commission value "$site" "$suite-roster") == enrolled ]];;
    forgejo-sso)
        grep -Fxq forgejo-sso-roster /usr/share/p0/site-policy.list
        grep -Fq '"v2/forgejo/r5":"application_sso"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" forgejo-sso-roster) == enrolled && ! -e $site/volumes/forgejo-bootstrap/forgejo-people ]]
        for setting in 'ENABLE_INTERNAL_SIGNIN = false' 'ACCOUNT_LINKING = disabled' 'USERNAME = userid'; do grep -Fxq "$setting" "$site/inputs/forgejo-runtime.ini"; done;;
    grafana-sso)
        grep -Fxq grafana-sso-roster /usr/share/p0/site-policy.list
        grep -Fq '"v3/grafana/r3":"application_sso"' /usr/share/p0/auth-plan.json
        [[ ! -e $site/grafana-personal && ! -e $site/inputs/grafana-runtime.env ]]
        for setting in GF_AUTH_GENERIC_OAUTH_VALIDATE_ID_TOKEN=true GF_AUTH_BASIC_ENABLED=false GF_AUTH_GENERIC_OAUTH_USE_PKCE=true; do grep -Fxq "$setting" "$site/inputs/grafana-oidc.env"; done;;
    grafana-direct)
        grep -Fq '"v3/grafana/r3":"native"' /usr/share/p0/auth-plan.json
        grep -Fxq grafana-native-roster /usr/share/p0/site-policy.list
        [[ $(/usr/libexec/p0/site-commission value "$site" owner-mail) == off && ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]];;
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
        ! grep -Eq 'upstream_oauth2|client_id: matrix-mas$|https://auth\.p0\.home\.arpa/' "$site/inputs/mas.yaml" || exit 1
        grep -Fxq '  password_registration_enabled: false' "$site/inputs/mas.yaml";;
    crowdsec) [[ $(/usr/libexec/p0/site-commission value "$site" prometheus-roster) == enrolled ]]
        systemctl is-active --quiet p0v3-vm-guard-decisions.service;;
    kopia-sso)
        [[ $(/usr/libexec/p0/site-commission value "$site" prometheus-roster) == enrolled ]]
        grep -Fq '"v3/kopia/r1":"scoped_operator_sso"' /usr/share/p0/auth-plan.json
        systemctl is-active --quiet p0-kopia-op.service
        [[ -S /run/p0-kopia-op/operator.sock && ! -e /run/p0-kopia-custody ]];;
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
        [[ $(/usr/libexec/p0/site-commission value "$site" sogo-sso-roster) == enrolled ]];;
    localmail*)
        if [[ $suite != localmail ]]; then
            grep -Fq '"v3/mailserver/r1":"via:sogo"' /usr/share/p0/auth-plan.json
        fi
        if [[ $suite == localmail-sso ]]; then
            grep -Fq '"v3/sogo/r2":"application_sso"' /usr/share/p0/auth-plan.json
            [[ $(/usr/libexec/p0/site-commission value "$site" sogo-sso-roster) == delivery ]]
        else
            [[ $(/usr/libexec/p0/site-commission value "$site" localmail-roster) == enrolled ]]
        fi;;
    donetick-sso) [[ $(/usr/libexec/p0/site-commission value "$site" chore-roster) == enrolled ]]
        case $(podman inspect --format '{{.Image}}' p0v3-vm-donetick) in
            b23a379c9f68f5684a85c97b643f9a7efd7d12b6a1d8fe8197ae336697cc48fc|78bee2dc23c79d1f70e1df0d8b510e34f67ae360d74c757ed96d86a4a9fd9629) ;;
            *) false;;
        esac
        grep -Fq '"donetick":"gated_application_sso"' /usr/share/p0/auth-plan.json
        grep -Fxq 'disable_password_auth: true' "$site/inputs/donetick-selfhosted.yaml";;
    donetick|donetick-direct) [[ $(/usr/libexec/p0/site-commission value "$site" chore-roster) == enrolled ]]
        case $(podman inspect --format '{{.Image}}' p0v3-vm-donetick) in
            9d1f549a3f2104f547878237de9f62295227313a951f7afb5ce0711b9554b7c4|0cb1bbc5eac6ff0bf8f4b023c7b4660dc00507cb9f75b838d219c3e49aec95da) ;;
            *) false;;
        esac;;
    firefly-direct)
        grep -Fq '"v3/firefly-iii/r5":"native"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" owner-mail) == off && $(/usr/libexec/p0/site-commission value "$site" finance-roster) == enrolled ]]
        for id in keycloak auth-gateway firefly-sso firefly-importer-sso; do [[ ! -e /etc/containers/systemd/p0v3-vm-$id.container ]]; done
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
    jupyterhub-sso)
        grep -Fq '"v3/jupyterhub/r1":"application_sso"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" hub-roster) == enrolled ]]
        case $(podman inspect --format '{{.Image}}' p0v3-vm-hub-controller) in
            213e3b59baeaad8129c63ee5e86e5408b9aa501a051dc40670ef6a558cd868ab|a53da4c3898e5a6fe2632e09b37e9b946d83cb7065c2f1b8fa794780864092d2) ;;
            *) exit 1;;
        esac;;
    jupyterhub-direct)
        grep -Fq '"v3/jupyterhub/r1":"native"' /usr/share/p0/auth-plan.json
        [[ $(/usr/libexec/p0/site-commission value "$site" hub-native-roster) == enrolled && ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]];;
    jupyterhub) [[ $(/usr/libexec/p0/site-commission value "$site" hub-roster) == enrolled ]];;
    wiki-direct) [[ $(/usr/libexec/p0/site-commission value "$site" wiki-native-roster) == enrolled ]]
        [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]];;
    wikijs) [[ $(/usr/libexec/p0/site-commission value "$site" wiki-roster) == enrolled ]];;
    homeassistant-sso)
        grep -Fq '"homeassistant":"application_sso"' /usr/share/p0/auth-plan.json
        grep -Fxq home-sso-roster /usr/share/p0/site-policy.list
        [[ $(/usr/libexec/p0/site-commission value "$site" home-sso-roster) == enrolled ]]
        case $(podman inspect --format '{{.Image}}' p0v3-vm-homeassistant) in
            180d77ee010a796a29e9b412b2e23b31efe5bc421f08b207dbc439856f4f15e5|ed7927c1a2eb387662c33f99233c8361d95c6d277526da5c1cbf1cf3ba0d9b69) ;;
            *) exit 1;;
        esac
        grep -Fxq '  auth_providers: []' "$site/volumes/homeassistant-config/configuration.yaml";;
    homeassistant-direct)
        grep -Fq '"home-native":"native"' /usr/share/p0/auth-plan.json
        [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]];;
    homeassistant) [[ $(/usr/libexec/p0/site-commission value "$site" owner-mail) == private-delivery ]];;
    *) exit 1;;
esac
# Only the MAC assigned by vm.py, on QEMU's restricted user network. No default route.
for addr in /sys/class/net/*/address; do
    if [[ $(<"$addr") == 52:54:00:70:00:01 ]]; then nic=${addr%/address}; nic=${nic##*/}; break; fi
done
busybox ip link set "${nic:?missing test NIC}" up
busybox ip addr add 10.0.2.15/24 dev "$nic"
proxy() {
    local address
    address=$(podman inspect --format "{{with index .NetworkSettings.Networks \"p0v3-vm-net-$1\"}}{{.IPAddress}}{{end}}" "p0v3-vm-$2")
    if [[ $suite == homeassistant-direct && $1 == home-web && $2 == caddy && $3 == 443 ]]; then
        [[ $address == 172.30.250.6 ]] # The sole trusted proxy on HA's pinned /29.
    else
        [[ $address =~ ^10\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
    fi
    systemd-run --quiet --unit="pw-$2" /usr/bin/systemd-socket-activate -l "10.0.2.15:$3" /usr/lib/systemd/systemd-socket-proxyd "$address:$3"
}
if [[ $suite == donetick-direct ]]; then
    [[ $(/usr/libexec/p0/site-commission value "$site" owner-mail) == off ]]
    [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]]
    grep -Fq '"mode":"direct"' /usr/share/p0/auth-plan.json
    proxy donetick-web caddy 443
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
case $suite in homeassistant-direct|grafana-direct|forgejo|forgejo-direct|sogo|localmail|localmail-direct|wiki-direct|jellyfin|jellyfin-direct|jupyterhub-direct|planka|mastodon|mastodon-direct|seafile-direct|onlyoffice-direct|donetick-direct|element-direct|erpnext-direct|firefly-direct) mail=no;; *) mail=yes;; esac
if [[ $mail == yes ]]; then proxy identity-mail mail 2993; fi
dir=$(mktemp -d /run/p0-browser.XXXXXXXX)
trap 'rm -rf "$dir"' EXIT
if [[ $suite == jellyfin || $suite == jellyfin-direct || $suite == jellyfin-sso ]]; then
    # Test media only, in the fresh site volume. Never import host/library contents.
    podman exec --user 1000 p0v3-vm-jellyfin mkdir /media/field-clips
    podman exec --user 1000 p0v3-vm-jellyfin /usr/lib/jellyfin-ffmpeg/ffmpeg -nostdin -v error -n \
        -f lavfi -i color=c=red:size=320x180:rate=10:duration=420 \
        -f lavfi -i sine=frequency=440:duration=420 \
        -vf "drawbox=w=iw:h=ih:color=blue:t=fill:enable='between(t,90,255)'" \
        -c:v libx264 -preset ultrafast -g 10 -pix_fmt yuv420p -c:a aac -movflags +faststart '/media/field-clips/Field Clock.mp4'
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
    /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
    /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
    for pair in reader:reader outsider:visitor nonmember:excluded; do
        for kind in issuer mailbox; do /usr/libexec/p0/owner-access "social-${pair#*:}-$kind" "$dir/${pair%:*}-$kind"; done
    done
    podman exec -i p0v3-vm-mastodon bin/rails runner - > "$dir/social-bindings" <<'RB'
ids = Identity.where(provider: 'openid_connect').includes(user: :account)
rows = ids.to_h do |link|
  user = link.user
  raise 'not an ordinary local subject' unless user.functional? && user.role.everyone? && user.account.local?
  [user.account.username, {sub: link.uid, id: user.account.id.to_s}]
end
raise 'unexpected commissioned roster' unless rows.keys.sort == %w[labowner labreader labvisitor]
puts rows.to_json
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
    /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
    /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
    for actor in member-a:editor member-b:viewer outsider:outsider nonmember:excluded; do
        for kind in issuer mailbox; do /usr/libexec/p0/owner-access "board-${actor#*:}-$kind" "$dir/${actor%:*}-$kind"; done
    done
elif [[ $suite == planka ]]; then
    /usr/libexec/p0/owner-access planka "$dir/owner-native"
elif [[ $suite == localmail* ]]; then
    envelope="$dir/owner-native"
    if [[ $suite == localmail-sso ]]; then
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
    ip=$(podman inspect --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-mail-data"}}{{.IPAddress}}{{end}}' p0v3-vm-mail)
    python3 -IB "$CREDENTIALS_DIRECTORY/p0-mail-envelope-test" "$ip" "$site/inputs/mail-ca.pem" "$envelope" > "$dir/envelope-result"
    if [[ $suite == localmail-sso ]]; then rm -f -- "$envelope"; fi
elif [[ $suite == sogo-sso ]]; then
    /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
    /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
    for actor in outsider:visitor nonmember:excluded; do
        for kind in issuer mailbox; do /usr/libexec/p0/owner-access "sogo-oidc-${actor#*:}-$kind" "$dir/${actor%:*}-$kind"; done
    done
    cp "$site/inputs/sogo-ca.pem" "$dir/"
elif [[ $suite == sogo ]]; then
    for role in owner outsider; do /usr/libexec/p0/owner-access "sogo-$role" "$dir/$role-native"; done
    cp "$site/inputs/sogo-ca.pem" "$dir/"
elif [[ $suite == forgejo-sso ]]; then
    for actor in owner:fjowner reader:fjcollab outsider:fjvisitor nonmember:fjexcluded; do
        for kind in issuer mailbox; do /usr/libexec/p0/owner-access "forgejo-${actor#*:}-$kind" "$dir/${actor%:*}-$kind"; done
    done
    python3 -IB - "$site/inputs/identity-realm.json" > "$dir/forgejo-subs" <<'PY'
import json,sys,uuid
users=json.load(open(sys.argv[1]))['users']; result={}
for who in ('fjowner','fjcollab','fjvisitor','fjexcluded'):
    u,=[u for u in users if u['username']==who]; assert u['groups']==([] if who=='fjexcluded' else ['/developers']); result[who]=str(uuid.UUID(u['id']))
assert len(set(result.values()))==4; print(json.dumps(result))
PY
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
        /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
        /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
    fi
    login=$(/usr/libexec/p0/site-commission value "$site" erp-restricted)
    for kind in "${erp_kinds[@]}"; do
        f=$site/site-render/slots/erp-restricted-$kind
        [[ -f $f && ! -L $f && $(stat -c '%u:%g:%a:%h:%s' "$f") == 0:0:400:1:32 ]]
        user=$login; if [[ $kind != issuer ]]; then user+=@p0.home.arpa; fi
        { printf 'login=%s\ninitial-password=' "$user"; od -An -v -tx1 "$f" | tr -d '[:space:]'; echo; } > "$dir/outsider-$kind"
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
        /usr/libexec/p0/owner-access keycloak "$dir/outsider-issuer"
        /usr/libexec/p0/owner-access mail "$dir/outsider-mailbox"
        python3 -IB - "$site/inputs/identity-realm.json" > "$dir/grafana-subs" <<'PY'
import json,sys,uuid
users=json.load(open(sys.argv[1]))['users']; subs={}
for name,groups in [('dashmaint',['/grafana-editors']),('dashviewer',['/grafana-viewers']),('labowner',['/operators','/users'])]:
    u,=[u for u in users if u['username']==name]; assert sorted(u['groups'])==groups; subs[name]=str(uuid.UUID(u['id']))
assert len(set(subs.values()))==3; print(json.dumps(subs))
PY
    else
        # Only native and historical sites use the shipped personal-account helper.
        hash=$(sha256sum "$site/commission.policy" | cut -c1-64)
        /usr/libexec/p0/grafana-people first-use "$hash" > "$dir/.people"
        mapfile -t people < "$dir/.people"; rm "$dir/.people"; [[ ${#people[@]} == 10 ]]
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
        /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
        /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
        kinds+=(issuer mailbox)
    fi
    for pair in reader:assignee outsider:visitor; do for kind in "${kinds[@]}"; do
        /usr/libexec/p0/owner-access "chore-${pair#*:}-$kind" "$dir/${pair%:*}-$kind"
    done; done
elif [[ $suite == firefly-sso ]]; then
    for actor in owner:member outsider:peer nonmember:excluded; do
        for kind in issuer mailbox; do /usr/libexec/p0/owner-access "finance-${actor#*:}-$kind" "$dir/${actor%:*}-$kind"; done
    done
    python3 -IB - "$site/inputs/identity-realm.json" > "$dir/finance-sub" <<'PY'
import json,sys,uuid
u, = [u for u in json.load(open(sys.argv[1]))['users'] if u['username']=='ledgerwriter' and u['groups']==['/users']]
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
    # The stock onboarding flow creates the first owner and native resident on this fresh site.
    systemctl is-active --quiet p0v3-vm-homeassistant.service
elif [[ $suite == homeassistant-sso ]]; then
    /usr/libexec/p0/owner-access keycloak "$dir/owner-issuer"
    /usr/libexec/p0/owner-access mail "$dir/owner-mailbox"
    for pair in reader:resident outsider:excluded; do
        role=${pair#*:}; login=$(/usr/libexec/p0/site-commission value "$site" "home-$role")
        for kind in issuer mailbox; do
            f=$site/site-render/slots/home-$role-$kind
            [[ -f $f && ! -L $f && $(stat -c '%u:%g:%a:%h:%s' "$f") == 0:0:400:1:32 ]]
            who=$login; [[ $kind != mailbox ]] || who+=@p0.home.arpa
            { printf 'login=%s\ninitial-password=' "$who"; od -An -v -tx1 "$f" | tr -d '[:space:]'; echo; } > "$dir/${pair%:*}-$kind"
        done
    done
    # Export public IDs only; the browser must identify these exact native users after sign-in.
    python3 -IB - "$site" > "$dir/home-ids" <<'PY'
import hashlib,json,pathlib,re,sys,uuid
s=pathlib.Path(sys.argv[1]); users=json.loads((s/'inputs/identity-realm.json').read_bytes())['users']; auth=json.loads((s/'volumes/homeassistant-config/.storage/auth').read_bytes())['data']; out={}
for name,role,title,group in [('labowner','owner','House owner','system-admin'),('homeresident','reader','House resident','system-users'),('homeexcluded','outsider',None,None)]:
    u,=[v for v in users if v['username']==name]; sub=str(uuid.UUID(u['id'])); key=hashlib.sha256(('https://auth.p0.home.arpa/realms/p0v3.'+sub).encode()).hexdigest(); out[role]={'sub':sub}
    matches=[v for v in auth['credentials'] if v['auth_provider_type']=='auth_oidc' and v['auth_provider_id']=='default' and v['data']=={'sub':key}]
    if title is None:
        assert not matches; continue
    cred,=matches; h,=[v for v in auth['users'] if v['id']==cred['user_id']]; assert h['name']==title and h['group_ids']==[group] and h['is_owner']==(role=='owner') and h['is_active'] and not h['system_generated'] and re.fullmatch('[0-9a-f]{32}', h['id']); out[role]['id']=h['id']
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
        python3 -IB -c 'import json,sys,uuid; u,=[u for u in json.load(open(sys.argv[1]))["users"] if u["username"]=="chatalice"]; print(uuid.UUID(u["id"]))' "$site/inputs/identity-realm.json" > "$dir/element-sub"
    fi
    for role in member-a member-b nonmember; do
        for kind in issuer mailbox; do
            /usr/libexec/p0/owner-access "element-$role-$kind" "$dir/$role-$kind"
        done
    done
else
case $suite in onlyoffice-direct|seafile-direct) kinds=(native);; onlyoffice-sso|seafile-sso) kinds=(issuer mailbox);; *) kinds=(issuer mailbox native);; esac
for role in owner reader outsider; do
    for kind in "${kinds[@]}"; do
        service=seafile-$role-$kind
        if [[ $role == owner ]]; then case $kind in issuer) service=keycloak;; mailbox) service=mail;; native) service=seafile;; esac; fi
        /usr/libexec/p0/owner-access "$service" "$dir/$role-$kind"
    done
done
cp "$site/inputs/seafile-ca.pem" "$dir/"
if [[ $suite == onlyoffice || $suite == onlyoffice-direct || $suite == onlyoffice-sso ]]; then cp "$site/inputs/onlyoffice-office-ca.pem" "$dir/"; fi
fi
if [[ $mail == yes ]]; then cp "$site"/inputs/{identity,mail}-ca.pem "$dir/"; fi
if [[ $1 == donetick-stock ]]; then
    # Observe the application's actual serving origin. Never rewrite ingress or import a CA.
    awk '$1=="public_host:" && NF==2 {print $2; count++} END {if(count!=1) exit 1}' "$site/inputs/donetick-selfhosted.yaml" > "$dir/chore-origin"
else cp "$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt" "$dir/edge-ca.pem"; fi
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
for file in "$dir"/*; do printf 'ITEM %s ' "${file##*/}" >&3; base64 -w0 "$file" >&3; echo >&3; done
echo READY >&3
if [[ $suite == planka-sso && ${2:-} == trace ]]; then
    for ((i=0;i<180;i++)); do
        seen=$(podman logs --tail 60 p0v3-vm-planka 2>&1 | grep -E '^BOARD-OIDC [A-Za-z0-9 -]{1,120}$' | tail -1 || :)
        if [[ -n $seen ]]; then printf '%s\n' "$seen" >&3; break; fi
        sleep 1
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
    for ((i=0;i<90;i++)); do
        info=$(podman logs --tail 100 p0v3-vm-mastodon 2>&1 || :)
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
    for ((i=0;i<300;i++)); do [[ ! -s /run/p0-kopia-op/verified ]] || break; sleep 1; done
    receipt=$(</run/p0-kopia-op/verified)
    [[ $receipt =~ ^[a-f0-9]{32}$ && $(snap) == "$kopia_object" && $(repo_pin) == "$kopia_before" ]]
    pin=$(printf '%s\n' "$kopia_object" "$kopia_before" | sha256sum | cut -d ' ' -f1)
    printf 'KOPIA-VERIFIED %s %s\n' "$receipt" "$pin" >&3
    exit 0
fi
if [[ $1 == forgejo-sso ]]; then
    # Forgejo alone may create/update the user. Read only the commissioned sub's
    # native ID and last-login counter; the source config contains a secret and is never read.
    sub=$(python3 -IB -c 'import json,sys,uuid; print(uuid.UUID(json.load(open(sys.argv[1]))["fjcollab"]))' "$dir/forgejo-subs")
    [[ $sub =~ ^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$ ]]
    sql="SELECT u.id,u.last_login_unix FROM \"user\" u JOIN login_source s ON s.id=u.login_source WHERE s.name='p0' AND s.is_active AND u.login_name='$sub' AND u.name='$sub' AND u.is_active AND NOT u.is_admin"
    first_id= first_login=0
    for ((i=0;i<300;i++)); do
        seen=$(podman exec --user 999 -e PGOPTIONS=-cdefault_transaction_read_only=on p0v3-vm-postgres psql -XqAt -F: -v ON_ERROR_STOP=1 -U postgres -d forgejo -c "$sql")
        if [[ -n $seen ]]; then
            [[ $seen =~ ^([1-9][0-9]*):([0-9]+)$ ]]
            id=${BASH_REMATCH[1]}; login_at=${BASH_REMATCH[2]}
            if [[ -z $first_id && $login_at != 0 ]]; then first_id=$id; first_login=$login_at
            elif [[ -n $first_id ]]; then
                [[ $first_id == "$id" ]]
                if (( login_at > first_login )); then printf 'FORGEJO-RETURNED %s\n' "$id" >&3; exit 0; fi
            fi
        fi
        sleep 2
    done
    exit 1
fi
if [[ $1 == element-sso ]]; then
    # Read-only witness on the isolated local socket. MAS, not this fixture, must create the link.
    sql="SELECT l.subject FROM users u JOIN upstream_oauth_links l USING (user_id) WHERE u.username='chatalice' AND NOT u.can_request_admin AND l.upstream_oauth_provider_id='018bf6bf-045a-a575-ed2f-68e2441a15ea'"
    for ((i=0;i<150;i++)); do
        linked=$(podman exec --user 999 -e PGOPTIONS=-cdefault_transaction_read_only=on p0v3-vm-postgres psql -XqAt -v ON_ERROR_STOP=1 -U postgres -d mas -c "$sql")
        if [[ -n $linked ]]; then [[ $linked == "$(<"$dir/element-sub")" ]]; echo MAS-LINKED >&3; exit 0; fi
        sleep 3
    done
    exit 1
fi

#!/bin/bash
# Transient systemd credential for the disposable no-NIC VM only. No requests,
# credentials, or raw diagnostics go to console/journal. This is not installed.
set +ax
set -euo pipefail
umask 077
export LC_ALL=C
exec </dev/null >/dev/null 2>&1
ulimit -c 0
trace=no
if [[ ${!#} == issuer-trace ]]; then
    trace=yes
    set -- "${@:1:$#-1}"
fi
seafile_image=
if [[ $# == 7 && $6 == seafile && $7 =~ ^[a-f0-9]{64}$ ]]; then seafile_image=$7; set -- "${@:1:6}"; fi
alerts_case=
if [[ $# == 7 && $6 == alertmanager && $7 =~ ^[a-f0-9]{64}$ ]]; then alerts_case=$7; set -- "${@:1:6}"; fi
[[ $EUID == 0 && ( $# == 2 || $# == 5 || ( $# == 6 && ( $6 == qbittorrent || $6 == grafana || $6 == prometheus || $6 == sogo || $6 == forgejo || $6 == alertmanager || $6 == ntfy || $6 == wikijs || $6 == seafile || $6 == searxng || ( $6 == searxng-mail && $3 == first-use ) ) ) ) && $1 =~ ^[a-f0-9-]{36}$ && $2 =~ ^[0-9]{1,5}$ ]]
phase=${3:-legacy}
op=H
if (( $# >= 5 )); then
    [[ $4 =~ ^[a-f0-9]{64}$ && $5 =~ ^[0-9]{1,5}$ ]]
    case $phase in first-use) op=I;; reboot|restore) op=V;; *) exit 1;; esac
fi
[[ $trace == no || ( ${6:-} != grafana && ${6:-} != qbittorrent && ( $phase == legacy || $phase == first-use ) ) ]]
# Test-only progress vocabulary. Never echo a command, URL, certificate or policy value.
mark() { printf '\nP0-BROWSER stage %s\n' "$1" > /dev/ttyS0; }
mark mount
site=/var/lib/p0
mountpoint -q "$site"
[[ $(findmnt -n -o UUID --mountpoint "$site") == "$1" ]]
[[ $(lsblk -ndo RO "$(findfs LABEL=P0ROOT)") == 1 ]]
for nic in /sys/class/net/*; do [[ ! -e $nic/device ]]; done
# The observer only requires the mount, so prepare and native jobs may still
# be in progress. Watch them without starting, restarting or stopping units.
settled() {
    local bundle=/usr/share/p0 state=$site/initializers unit identity path suffix status
    # Diagnostic cursor into the immutable plan; never put paths, units or receipt contents on the wire.
    init_row=0 init_check=prepare
    timeout 5 systemctl is-active --quiet p0-site-prepare.service || return 1
    init_check=plan
    [[ -f $bundle/initializers.tsv ]] || return 1
    [[ -s $bundle/initializers.tsv ]] || return 0
    initializer_plan "$bundle" "$state" || return 1
    while IFS=$'\t' read -r unit identity; do
        ((++init_row)); init_check=row
        [[ $unit =~ ^p0v3-vm-[a-z][a-z0-9-]{0,39}$ && $identity =~ ^[a-f0-9]{64}$ ]] || return 1
        for suffix in started completed; do
            init_check=$suffix
            path=$state/$unit.$suffix
            initializer_stamp "$path" "$identity" || return 1
        done
        init_check=unit-state
        status=$(timeout 5 systemctl show --no-pager -p ActiveState,SubState,Result "$unit.service") || return 1
        if [[ $phase == first-use ]]; then
            grep -Fxq ActiveState=active <<< "$status" && grep -Fxq SubState=exited <<< "$status" &&
                grep -Fxq Result=success <<< "$status" || return 1
        else
            grep -Fxq ActiveState=inactive <<< "$status" && grep -Fxq Result=exec-condition <<< "$status" || return 1
        fi
    done < "$state/plan.tsv"
}
initializer_plan() {
    local bundle=$1 state=$2
    [[ -d $state && ! -L $state && $(stat -c '%u:%g:%a' -- "$state") == 0:0:700 &&
       -f $state/plan.tsv && ! -L $state/plan.tsv && $(stat -c '%u:%g:%a:%h' -- "$state/plan.tsv") == 0:0:400:1 ]] &&
        cmp -s -- "$bundle/initializers.tsv" "$state/plan.tsv"
}
initializer_stamp() {
    [[ -f $1 && ! -L $1 && $(stat -c '%u:%g:%a:%h:%s' -- "$1") == 0:0:600:1:65 && $(<"$1") == "$2" ]]
}
watcher=
if [[ $phase != legacy ]]; then
    (
        end=$((SECONDS + $5 - 5))
        next=$((SECONDS + 60))
        until settled; do
            (( SECONDS < end )) || exit 1
            if (( SECONDS >= next && init_row <= 128 )); then
                printf '\nP0-BROWSER init-v1 unconfirmed %d %s\n' "$init_row" "$init_check" > /dev/ttyS0 || :
                next=$((SECONDS + 60))
            fi
            sleep 2
        done
        # Fixed marker only; no status lines, credentials, or process output.
        printf '\nP0-BROWSER native-initializers-settled\n' > /dev/ttyS0
    ) &
    watcher=$!
fi
mark policy
deadline=$((SECONDS + $2))
until [[ $(/usr/libexec/p0/site-commission value "$site" owner-login) == labowner &&
         $(/usr/libexec/p0/site-commission value "$site" owner-email) == labowner@p0.invalid ]]; do
    (( SECONDS < deadline )) || exit 1
    sleep 1
done
modprobe virtio_console
port=/dev/virtio-ports/p0.disposable.browser
host=auth.p0.home.arpa
ca=$site/inputs/identity-ca.pem
sub=$site/site-render/slots/site-owner-sub
if [[ ${6:-} == forgejo ]]; then
    [[ $trace == no && $(/usr/libexec/p0/site-commission value "$site" forgejo-roster) == enrolled ]]
    host=forgejo.p0.home.arpa
    ca=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt
elif [[ ${6:-} == sogo ]]; then
    [[ $trace == no && $(/usr/libexec/p0/site-commission value "$site" sogo-roster) == enrolled ]]
    host=groupware.p0.home.arpa
    ca=$site/inputs/sogo-ca.pem
fi
private=$(mktemp -d /run/p0-browser.XXXXXXXX)
trap 'rm -rf -- "$private"; if [[ -n $watcher ]]; then wait "$watcher" || :; fi' EXIT

identity_ip() {
    timeout 5 podman --remote=false inspect --type container --format \
        '{{with index .NetworkSettings.Networks "p0v3-vm-net-identity-web"}}{{.IPAddress}}{{end}}' "$1"
}
private_ipv4() {
    local octet a b c d
    [[ $1 =~ ^(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3})$ ]] || return 1
    IFS=. read -r a b c d <<< "$1"
    for octet in "$a" "$b" "$c" "$d"; do (( 10#$octet <= 255 )) || return 1; done
}
# Classify only a complete, exact HTTP/1.x status line, never headers or body.
http_class() {
    local line=${1:0:512}
    local pattern='^HTTP/1\.[01] ([1-5][0-9]{2}) [ -~]*'$'\r$'
    [[ $line == *$'\r\n'* ]] || return 0
    line=${line%%$'\n'*}
    if [[ $line =~ $pattern ]]; then
        case ${BASH_REMATCH[1]} in
            200) http=200;;
            *) http=${BASH_REMATCH[1]:0:1}xx;;
        esac
    fi
}
# Readiness probes only the fixed Caddy container on its private identity network.
# Validate the actual TLS chain and hostname before accepting the one-time handoff.
ready() {
    local reply
    caddy=unknown network=unknown tls=unknown http=none
    # Even an inspect opens the local engine. The observer must not race the
    # service that initializes its storage or imports the release archives.
    timeout 5 systemctl is-active --quiet p0-site-prepare.service || return 1
    [[ -c $port && -f $ca && ! -L $ca && -s $ca && $(stat -c %s "$ca") -le 8192 ]] || return 1
    if [[ $host == forgejo.p0.home.arpa ]]; then
        timeout 5 systemctl is-active --quiet p0v3-vm-forgejo.service || return 1
        ip=$(timeout 5 podman --remote=false inspect --type container --format \
            '{{with index .NetworkSettings.Networks "p0v3-vm-net-forgejo-web"}}{{.IPAddress}}{{end}}' p0v3-vm-caddy) || return 1
        private_ipv4 "$ip" || return 1
        timeout 8 openssl s_client -connect "$ip:443" -servername "$host" -verify_hostname "$host" \
            -verify_return_error -CAfile "$ca" -no-CApath -no-CAstore </dev/null >/dev/null || return 1
        return 0
    fi
    if [[ $host == groupware.p0.home.arpa ]]; then
        local service
        for service in groupware sogod mail; do
            timeout 5 systemctl is-active --quiet "p0v3-vm-$service.service" || return 1
        done
        ip=$(timeout 5 podman --remote=false inspect --type container --format \
            '{{with index .NetworkSettings.Networks "p0v3-vm-net-sogo-web"}}{{.IPAddress}}{{end}}' p0v3-vm-caddy) || return 1
        private_ipv4 "$ip" || return 1
        timeout 8 openssl s_client -connect "$ip:443" -servername "$host" -verify_hostname "$host" \
            -verify_return_error -CAfile "$ca" -no-CApath -no-CAstore </dev/null >/dev/null || return 1
        return 0
    fi
    ip=$(identity_ip p0v3-vm-caddy) || return 1
    caddy=present network=no
    private_ipv4 "$ip" || return 1
    network=yes tls=unconfirmed
    reply=$(printf 'GET /realms/p0v3/.well-known/openid-configuration HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n' "$host" |
        timeout 10 openssl s_client -quiet -ignore_unexpected_eof -connect "$ip:443" -servername "$host" \
            -verify_hostname "$host" -verify_return_error -CAfile "$ca" -no-CApath -no-CAstore) || return 1
    if [[ $trace == yes ]]; then tls=verified; http_class "$reply"; fi
    [[ $reply =~ ^HTTP/1\.[01]\ 200 && $reply == *'"issuer":"https://auth.p0.home.arpa/realms/p0v3"'* ]]
}

# Diagnostics only: provide fixed tokens to the existing serial filter. Count
# exact pins from the selected immutable manifest, not tags or archive files.
trace_images() {
    local pins=$1 row listing id total=0 present=0
    local pattern=$'^[a-z][a-z0-9-]{0,39}\\.oci\t([a-f0-9]{64})$'
    local -A local_ids=()
    [[ -f $pins && ! -L $pins && $(stat -c %s -- "$pins") -le 16384 ]] || return 1
    # Append a non-LF sentinel to preserve framing through command substitution.
    if [[ $2 == yes ]] && listing=$(timeout -k 1 4 podman --remote=false images --all --no-trunc --format '{{.ID}}' | head -c 65537 && printf .) &&
        (( ${#listing} <= 65537 )) && [[ $listing == . || $listing == *$'\n.' ]]; then
        while IFS= read -r id; do
            [[ $id == . ]] && break
            id=${id#sha256:}
            if [[ ! $id =~ ^[a-f0-9]{64}$ ]]; then listing=; break; fi
            local_ids[$id]=1
        done <<< "$listing"
    else
        listing=
    fi
    while IFS= read -r row; do
        [[ $row =~ $pattern ]] && (( ++total <= 128 )) || return 1
        id=${BASH_REMATCH[1]}
        if [[ ${local_ids[$id]-} ]]; then (( ++present )); fi
    done < "$pins"
    [[ -z $row ]] || return 1
    [[ -n $listing ]] || present=-
    printf '%s/%s' "$present" "$total"
}
trace_initializers() {
    local bundle=$1 state=$2 pins=$1/initializers.tsv row unit id total=0 started=0 completed=0 plan=no
    local pattern=$'^(p0v3-vm-[a-z][a-z0-9-]{0,39})\t([a-f0-9]{64})$'
    [[ -f $pins && ! -L $pins && $(stat -c %s -- "$pins") -le 16384 ]] || return 1
    if [[ -s $pins ]] && initializer_plan "$bundle" "$state"; then plan=yes; fi
    while IFS= read -r row; do
        [[ $row =~ $pattern ]] && (( ++total <= 128 )) || return 1
        unit=${BASH_REMATCH[1]} id=${BASH_REMATCH[2]}
        if [[ $plan == yes ]]; then
            if initializer_stamp "$state/$unit.completed" "$id"; then (( ++completed )); fi
            if initializer_stamp "$state/$unit.started" "$id"; then (( ++started )); fi
        fi
    done < "$pins"
    [[ -z $row ]] || return 1
    if (( total > 0 )) && [[ $plan == no ]]; then started=- completed=-; fi
    printf '%s/%s/%s' "$started" "$completed" "$total"
}
trace_sample() {
    local status line prepare=unknown result=unknown images initializers kc=unconfirmed addr rc=0 engine=no
    local exact_200='^HTTP/1\.[01] 200 [ -~]*'$'\r$'
    if status=$(timeout -k 1 3 systemctl show --no-pager -p ActiveState,Result p0-site-prepare.service); then
        while IFS= read -r line; do
            case $line in
                ActiveState=active) prepare=active;;
                ActiveState=activating) prepare=activating;;
                ActiveState=failed) prepare=failed;;
                ActiveState=inactive) prepare=inactive;;
                Result=timeout) result=timeout;;
            esac
        done <<< "$status"
        if [[ $prepare == failed && $result == timeout ]]; then prepare=failed-timeout; fi
    fi
    case $prepare in
        active|failed|failed-timeout)
            [[ ! -L $site/oci-canonical && -d $site/oci-canonical/overlay-images &&
               ! -L $site/oci-canonical/overlay-images && -s $site/oci-canonical/overlay-images/images.json &&
               ! -L $site/oci-canonical/overlay-images/images.json ]] && engine=yes;;
    esac
    images=$(trace_images /usr/share/p0/images.tsv "$engine") || images=-/-
    initializers=$(trace_initializers /usr/share/p0 "$site/initializers") || initializers=-/-/-
    if [[ $engine == yes && $caddy == unknown ]]; then
        timeout -k 1 3 podman --remote=false container exists p0v3-vm-caddy || rc=$?
        case $rc in 0) caddy=present;; 1) caddy=missing;; esac
    fi
    # Management endpoint, not the proxied issuer. No exec inside the container.
    if [[ $engine == yes ]] && addr=$(identity_ip p0v3-vm-keycloak) && private_ipv4 "$addr" &&
        timeout -k 1 3 bash -c '
            exec 3<>"/dev/tcp/$1/9000" || exit 1
            printf "GET /health/ready HTTP/1.0\r\nHost: localhost\r\n\r\n" >&3 || exit 1
            IFS= read -r -t 2 -n 512 line <&3 && [[ ${#line} -lt 512 && $line =~ $2 ]]
        ' bash "$addr" "$exact_200"; then kc=ready; fi
    printf '\nP0-BROWSER issuer-v1 sample %s %s %s %s %s %s %s %s %s\n' \
        "$1" "$prepare" "$images" "$initializers" "$caddy" "$network" "$tls" "$http" "$kc" > /dev/ttyS0
}
mark issuer
sample_at=$((SECONDS + 60))
# Short budgets can sample before 60s, but never extend the issuer deadline.
if (( sample_at > deadline - 25 )); then sample_at=$((deadline - 25)); fi
sample=0 sample_pid=
until ready; do
    if (( SECONDS >= deadline )); then
        if [[ $trace == yes ]]; then printf '\nP0-BROWSER issuer-v1 timeout\n' > /dev/ttyS0 || :; fi
        exit 1
    fi
    if [[ $trace == yes ]] && (( SECONDS >= sample_at && sample < 128 )) &&
        { [[ -z $sample_pid ]] || ! kill -0 "$sample_pid" 2>/dev/null; }; then
        trace_sample "$((++sample))" &
        sample_pid=$!
        sample_at=$((SECONDS + 120))
        if (( sample_at > deadline - 25 && SECONDS < deadline - 45 )); then
            sample_at=$((deadline - 25))
        fi
    fi
    sleep 1
done
mark subject
chmod 0600 -- "$port"
if [[ ${6:-} != forgejo && ${6:-} != sogo ]]; then
    [[ -f $sub && ! -L $sub && $(stat -c '%u:%g:%a:%h:%s' "$sub") == 0:0:400:1:32 ]]
    hex=$(od -An -tx1 -v -N16 "$sub" | tr -d '[:space:]')
    [[ $hex =~ ^[a-f0-9]{32}$ ]]
    variant=$(( (16#${hex:16:1} & 3) | 8 ))
    printf -v subject '%s-%s-4%s-%x%s-%s' "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" "$variant" "${hex:17:3}" "${hex:20:12}"
fi
if [[ $phase != legacy ]]; then
    mark custody
    imported=${CREDENTIALS_DIRECTORY:?}/p0-commission-v1
    if [[ $phase == first-use ]]; then
        [[ -f $imported && ! -L $imported ]]
        cmp -s -- "$imported" "$site/commission.policy"
    else
        [[ ! -e $imported && ! -L $imported ]]
        prepare_credential=/run/credentials/p0-site-prepare.service/p0-commission-v1
        [[ ! -e $prepare_credential && ! -L $prepare_credential ]]
    fi
    /usr/libexec/p0/site-commission verify "$site"
    requirements=/usr/share/p0/site-policy.list
    [[ -f $requirements && ! -L $requirements ]]
    if grep -Fxq qbt-legal "$requirements"; then
        [[ $(/usr/libexec/p0/site-commission value "$site" qbt-legal) == true ]]
    fi
    policy_hash=$(sha256sum < "$site/commission.policy"); policy_hash=${policy_hash%% *}
    [[ $policy_hash == "$4" ]]
    # Require the original site identity claim, not merely its ext4 UUID.
    die() { exit 1; }
    source /usr/libexec/p0/site-identity
    [[ -f $site/.site-id.sha256 && ! -L $site/.site-id.sha256 ]]
    site_identity_verify "$site"
    IFS= read -r site_id < "$site/site-id"
    # Check the served leaf under the site CA and pinned hostname, not a local
    # file that might differ from what the ingress presents.
    mark certificate
    tls=$(timeout 10 openssl s_client -connect "$ip:443" -servername "$host" -verify_hostname "$host" \
        -verify_return_error -CAfile "$ca" -no-CApath -no-CAstore </dev/null)
    if [[ ${6:-} == forgejo || ${6:-} == sogo || ${6:-} == grafana || ${6:-} == qbittorrent ]]; then
        printf '%s\n' "$tls" | openssl x509 -noout -ext subjectAltName |
            tail -n +2 | tr ',' '\n' | awk -v san="DNS:$host" '$1 == san { found=1 } END { exit !found }'
    fi
    leaf=$(printf '%s\n' "$tls" | openssl x509 -outform DER | sha256sum); leaf=${leaf%% *}
    unset tls
fi
mark handoff
if [[ ${6:-} == qbittorrent ]]; then
    [[ $(/usr/libexec/p0/site-commission value "$site" qbt-fixture) == temporary-private-original-v1 &&
       $(/usr/libexec/p0/site-commission value "$site" qbt-legal) == true &&
       $(/usr/libexec/p0/site-commission value "$site" owner-mail) == private-delivery ]]
    grep -Fxq qbt-private-peer /usr/share/p0/site-policy.list
    until settled; do (( SECONDS < deadline )) || exit 1; sleep 2; done
    for service in auth-gateway qbittorrent mail; do
        until timeout 5 systemctl is-active --quiet "p0v3-vm-$service.service"; do (( SECONDS < deadline )) || exit 1; sleep 2; done
    done
    qbt_actor=${CREDENTIALS_DIRECTORY:?}/p0-qbt-actor
    [[ -x /usr/bin/python3 && -f $qbt_actor && ! -L $qbt_actor &&
       $(sha256sum < "$qbt_actor") == '20835271402963e5fc919f06af938f5a817121df4e0a5db6dbe24d3e405cfb6d  -' &&
       -c /dev/virtio-ports/p0.disposable.qbt ]]
fi
if [[ ${6:-} == prometheus ]]; then
    [[ $(/usr/libexec/p0/site-commission value "$site" prometheus-roster) == enrolled ]]
    until settled; do (( SECONDS < deadline )) || exit 1; sleep 2; done
    metrics_export=$site/inputs/.prometheus-browser-export.intent
    metrics_marker() { printf 'PROMETHEUS-V1\n%s\n%s\n%s\n' "$site_id" "$policy_hash" "$leaf"; }
    if [[ $phase == first-use ]]; then
        [[ ! -e $metrics_export && ! -L $metrics_export ]]
        (set -C; metrics_marker > "$metrics_export")
        sync -f "$metrics_export"
    else
        [[ -f $metrics_export && ! -L $metrics_export && $(stat -c '%u:%g:%a:%h' "$metrics_export") == 0:0:600:1 ]]
        metrics_marker | cmp -s -- "$metrics_export" -
    fi
fi
public_pins=()
if [[ ${6:-} == grafana ]]; then
    [[ $(/usr/libexec/p0/site-commission value "$site" grafana-roster) == enrolled ]]
    until settled; do (( SECONDS < deadline )) || exit 1; sleep 2; done
    handoff_source=/usr/libexec/p0/grafana-handoff
    [[ -f $handoff_source && ! -L $handoff_source && $(sha256sum < "$handoff_source") == 'd2500e5f6e808685f53e9a3111589dabbf65b1b727c51f23d0f333be4dc1d7c5  -' ]]
    # Bind the served SNI leaves before any credentials are exported. Refuse a
    # wildcard/CN-only name even if it passed OpenSSL's hostname verification.
    grafana_leaf() {
        local address=$1 name=$2 trust=$3 chain
        [[ -f $trust && ! -L $trust && -s $trust && $(stat -c %s -- "$trust") -le 8192 ]] || return 1
        chain=$(timeout 10 openssl s_client -connect "$address" -servername "$name" -verify_hostname "$name" \
            -verify_return_error -CAfile "$trust" -no-CApath -no-CAstore </dev/null) || return 1
        printf '%s\n' "$chain" | openssl x509 -noout -ext subjectAltName |
            tail -n +2 | tr ',' '\n' | awk -v san="DNS:$name" '$1 == san { found=1 } END { exit !found }' || return 1
        printf '%s\n' "$chain" | openssl x509 -outform DER | sha256sum | cut -c1-64
    }
    root=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt
    until gateway_pin=$(grafana_leaf "$ip:443" keycloak-auth.p0.home.arpa "$root") &&
        app_pin=$(grafana_leaf "$ip:443" grafana.p0.home.arpa "$root"); do
        (( SECONDS < deadline )) || exit 1; sleep 2
    done
    intent=$site/inputs/.grafana-browser-export.intent
    marker() { printf 'GRAFANA1\n%s\n%s\n%s\n%s\n%s\n' "$site_id" "$policy_hash" "$leaf" "$gateway_pin" "$app_pin"; }
    if [[ $phase == first-use ]]; then
        [[ ! -e $intent && ! -L $intent ]]
        mail_ip=$(timeout 5 podman --remote=false inspect --type container --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-identity-mail"}}{{.IPAddress}}{{end}}' p0v3-vm-mail)
        private_ipv4 "$mail_ip"
        mail_pin=$(grafana_leaf "$mail_ip:2993" mail "$site/inputs/mail-ca.pem")
        [[ $(openssl x509 -in "$site/pki/mail/cert.pem" -outform DER | sha256sum) == "$mail_pin  -" ]]
        (set -C; marker > "$intent")
        sync -f "$intent"; sync -f "$site/inputs"
    else
        [[ -f $intent && ! -L $intent && $(stat -c '%u:%g:%a:%h' -- "$intent") == 0:0:600:1 ]]
        marker | cmp -s -- "$intent" -
    fi
    # The old immutable helper uses private-local G/J. Translate once at this
    # outer, single writer; G/J themselves never reach the wire for Grafana.
    source "$handoff_source"
    grafana_handoff
    [[ $(awk 'NR==4 {print; exit}' "$private/handoff") == "$gateway_pin" &&
       $(awk 'NR==5 {print; exit}' "$private/handoff") == "$app_pin" ]]
    if [[ $phase == first-use ]]; then
        [[ ${public_pins[*]} == "$mail_ip" ]]
        op=E
    else
        [[ ${#public_pins[@]} == 0 ]]
        op=U
    fi
elif [[ ${6:-} == sogo ]]; then
    expected_leaf=$site/inputs/sogo-caddy-web.pem
    [[ -f $expected_leaf && ! -L $expected_leaf && $(stat -c %s "$expected_leaf") -le 8192 ]]
    expected=$(openssl x509 -in "$expected_leaf" -outform DER | sha256sum)
    [[ $leaf == "${expected%% *}" ]]
    # Do not export either slot until the native jobs have settled on this boot.
    until settled; do (( SECONDS < deadline )) || exit 1; sleep 2; done
    intent=$site/inputs/.sogo-browser-export.intent
    marker() { printf 'SOGO1\n%s\n%s\n%s\n' "$site_id" "$policy_hash" "$leaf"; }
    op=B
    {
        printf '%s\n' "$site_id" "$policy_hash" "$leaf"
        cat -- "$ca"
        if [[ $phase == first-use ]]; then
            op=G
            [[ ! -e $intent && ! -L $intent ]]
            (set -C; marker > "$intent")
            sync -f "$intent"
            for pair in owner:groupwriter outsider:groupvisitor; do
                /usr/libexec/p0/owner-access "sogo-${pair%:*}" "$private/actor"
                { IFS= read -r login && IFS= read -r pass && ! IFS= read -r extra &&
                    [[ -z $extra && $login == "login=${pair#*:}" && $pass =~ ^initial-password=[a-f0-9]{64}$ ]]; } < "$private/actor" || exit 1
                printf '%s\n' "${pass#initial-password=}"
                unset pass
                rm -- "$private/actor"
            done
        else
            [[ -f $intent && ! -L $intent && $(stat -c '%u:%g:%a:%h:%s' "$intent") == 0:0:600:1:173 ]]
            marker | cmp -s -- "$intent" -
        fi
    } > "$private/handoff"
elif [[ ${6:-} == forgejo ]]; then
    op=K
    {
        printf '%s\n' "$site_id" "$policy_hash" "$leaf"
        cat -- "$ca"
        if [[ $phase == first-use ]]; then
            op=J
            # Global intent precedes the first export; owner-access journals each
            # individual release. A partial export blocks a new attempt on this site.
            intent=$site/inputs/.forgejo-browser-export.intent
            [[ ! -e $intent && ! -L $intent ]]
            (set -C; printf 'FORGEJO1\n%s\n%s\n' "$site_id" "$policy_hash" > "$intent")
            sync -f "$intent"
            for role in owner collaborator nonmember; do
                /usr/libexec/p0/owner-access "forgejo-$role-initial" "$private/actor"
                cat -- "$private/actor"
                rm -- "$private/actor"
            done
        fi
    } > "$private/handoff"
    if [[ $op == K ]]; then
        intent=$site/inputs/.forgejo-browser-export.intent
        [[ -f $intent && ! -L $intent && $(stat -c '%u:%g:%a:%h:%s' "$intent") == 0:0:600:1:111 ]]
        printf 'FORGEJO1\n%s\n%s\n' "$site_id" "$policy_hash" | cmp -s -- "$intent" -
    fi
elif [[ ${6:-} == seafile ]]; then
    [[ $seafile_image =~ ^[a-f0-9]{64}$ ]]
    op=T; [[ $phase != first-use ]] || op=S
    for daemon in auth-gateway seafile-files mail; do
        until timeout 5 systemctl is-active --quiet "p0v3-vm-$daemon.service"; do
            (( SECONDS < deadline )) || exit 1; sleep 2
        done
    done
    source "${CREDENTIALS_DIRECTORY:?}/p0-seafile-observer"
    seafile_observe
elif [[ ${6:-} == ntfy ]]; then
    op=R; [[ $phase != first-use ]] || op=N
    /usr/libexec/p0/ntfy-observe "$phase" "$private"
    if [[ $op == N ]]; then
        mail_ip=$(timeout 5 podman --remote=false inspect --type container --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-identity-mail"}}{{.IPAddress}}{{end}}' p0v3-vm-mail)
        private_ipv4 "$mail_ip"; public_pins=("$mail_ip")
    fi
elif [[ ${6:-} == alertmanager ]]; then
    [[ $(/usr/libexec/p0/site-commission value "$site" alertmanager-excluded) == alertsvisitor ]]
    [[ $alerts_case =~ ^[a-f0-9]{64}$ ]]
    source "${CREDENTIALS_DIRECTORY:?}/p0-alertmanager-native"
    timeout 5 systemctl is-active --quiet p0v3-vm-alertmanager.service
    root=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt
    op=Z; [[ $phase != first-use ]] || op=Y
    {
        printf '%s\n' "$site_id" "$policy_hash" "$leaf"
        for h in keycloak-auth.p0.home.arpa alerts.p0.home.arpa; do
            chain=$(timeout 8 openssl s_client -connect "$ip:443" -servername "$h" -verify_hostname "$h" -verify_return_error -CAfile "$root" -no-CApath -no-CAstore </dev/null)
            pin=$(printf '%s\n' "$chain" | openssl x509 -outform DER | sha256sum); printf '%s\n' "${pin%% *}"
        done
        alerts_native_original "$phase" "$alerts_case" "$site_id" "$policy_hash" "$subject" "${pin%% *}"
        printf '%s\n' "$subject"
        slot=$site/site-render/slots/alertmanager-excluded-sub
        [[ $(realpath -e "$slot") == "$slot" && $(stat -c '%u:%g:%a:%h:%s' "$slot") == 0:0:400:1:32 ]]
        hex=$(od -An -tx1 -v -N16 "$slot" | tr -d '[:space:]'); variant=$(( (16#${hex:16:1} & 3) | 8 ))
        printf '%s-%s-4%s-%x%s-%s\n' "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" "$variant" "${hex:17:3}" "${hex:20:12}"
        cat "$ca" "$root"
        if [[ $op == Y ]]; then
            for pair in keycloak:labowner mail:labowner@p0.home.arpa alertmanager-excluded-issuer:alertsvisitor alertmanager-excluded-mailbox:alertsvisitor@p0.home.arpa; do
                /usr/libexec/p0/owner-access "${pair%%:*}" "$private/actor"
                { IFS= read -r login && IFS= read -r pass && ! IFS= read -r extra && [[ -z $extra && $login == "login=${pair#*:}" && $pass =~ ^initial-password=[0-9a-f]{64}$ ]]; } < "$private/actor" || exit 1
                printf '%s\n' "${pass#initial-password=}"; unset pass; rm "$private/actor"
            done
            openssl x509 -in "$site/pki/mail/cert.pem" -outform DER | sha256sum | cut -c1-64
            cat "$site/inputs/mail-ca.pem"
        fi
    } > "$private/handoff"
    if [[ $op == Y ]]; then
        mail_ip=$(timeout 5 podman --remote=false inspect --type container --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-identity-mail"}}{{.IPAddress}}{{end}}' p0v3-vm-mail)
        private_ipv4 "$mail_ip"; public_pins=("$mail_ip")
    fi
elif [[ ${6:-} == wikijs ]]; then
    [[ $(/usr/libexec/p0/site-commission value "$site" wiki-roster) == enrolled ]]
    if /usr/libexec/p0/site-commission value "$site" qbt-legal >/dev/null 2>&1; then
        [[ $(wc -l < /usr/share/p0/initializers.tsv) == 52 && $(wc -l < /usr/share/p0/services.list) == 115 ]]
    else
        [[ $(sha256sum < /usr/share/p0/site-policy.list) == '75e9b11987d8f5ed97204478aab91243c1de8b2afe0c8c292cec0f50b9b8674d  -' &&
           $(sha256sum < /usr/share/p0/services.list) == '6c0dc7d881f7560b84ae6ee8369ba8ffe828de5ded85f93100cf42b649fac171  -' &&
           $(sha256sum < /usr/share/p0/initializers.tsv) == '7c50ed583ffe42e4cec2de5717f8b43e6f89319cded3f33103487539794708b7  -' ]]
    fi
    for service in wikijs mail; do
        until timeout 5 systemctl is-active --quiet "p0v3-vm-$service.service"; do (( SECONDS < deadline )) || exit 1; sleep 2; done
    done
    wiki=wiki.p0.home.arpa; root=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt
    until chain=$(timeout 8 openssl s_client -connect "$ip:443" -servername "$wiki" -verify_hostname "$wiki" -verify_return_error -CAfile "$root" -no-CApath -no-CAstore </dev/null); do (( SECONDS < deadline )) || exit 1; sleep 2; done
    pin=$(printf '%s\n' "$chain" | openssl x509 -outform DER | sha256sum); unset chain
    op=X; [[ $phase != first-use ]] || op=W
    {
        printf '%s\n' "$site_id" "$policy_hash" "$leaf" "${pin%% *}"
        for role in member-a member-b nonmember; do
            seed=$site/site-render/slots/wiki-$role-sub
            [[ -f $seed && ! -L $seed && $(stat -c '%u:%g:%a:%h:%s' "$seed") == 0:0:400:1:32 ]]
            hex=$(od -An -tx1 -v -N16 "$seed" | tr -d '[:space:]'); variant=$(( (16#${hex:16:1} & 3) | 8 ))
            printf '%s-%s-4%s-%x%s-%s\n' "${hex:0:8}" "${hex:8:4}" "${hex:13:3}" "$variant" "${hex:17:3}" "${hex:20:12}"
        done
        cat "$ca" "$root"
        if [[ $op == W ]]; then
            for pair in member-a:wikieditora member-b:wikieditorb nonmember:wikivisitor; do
                for kind in password reader; do
                    /usr/libexec/p0/owner-access "wiki-${pair%:*}-$kind" "$private/actor"
                    expected=${pair#*:}; [[ $kind != reader ]] || expected+=@p0.home.arpa
                    { IFS= read -r login && IFS= read -r pass && ! IFS= read -r extra && [[ -z $extra && $login == "login=$expected" && $pass =~ ^initial-password=[0-9a-f]{64}$ ]]; } < "$private/actor" || exit 1
                    printf '%s\n' "${pass#initial-password=}"; unset pass; rm "$private/actor"
                done
            done
            openssl x509 -in "$site/pki/mail/cert.pem" -outform DER | sha256sum | cut -c1-64
            cat "$site/inputs/mail-ca.pem"
        fi
    } > "$private/handoff"
    if [[ $op == W ]]; then
        mail_ip=$(timeout 5 podman --remote=false inspect --type container --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-identity-mail"}}{{.IPAddress}}{{end}}' p0v3-vm-mail)
        private_ipv4 "$mail_ip"; public_pins=("$mail_ip")
    fi
else
{
    # Non-first-use phases cannot invoke owner-access or open the owner file.
    if [[ $phase == legacy || $phase == first-use ]]; then
        /usr/libexec/p0/owner-access keycloak "$private/owner"
        {
            IFS= read -r login
            IFS= read -r password
            IFS= read -r extra && exit 1
            [[ -z $extra && $login == login=labowner && $password =~ ^initial-password=[a-f0-9]{64}$ ]]
            printf '%s\n' "${password#initial-password=}"
        } < "$private/owner"
        unset password
        rm -- "$private/owner"
    fi
    if [[ $phase != legacy ]]; then printf '%s\n' "$site_id" "$policy_hash" "$leaf"; fi
    printf '%s\n' "$subject"
    # Only the single explicitly named public CA, never a key, seed or directory.
    cat -- "$ca"
} > "$private/handoff"
fi

# Debian essential perl-base; no guest package installs. Wire: !BII header
# (one ASCII opcode, stream ID, payload length); H/I/V handoff once (ID 0),
# O open, D data, F half-close, R reset. The client cannot supply an address/command.
# Opt-in lifecycle only: P/0 immediately follows I/V with three DER leaf
# hashes (issuer, gateway, app), then one public Caddy CA. The pinned r10
# generated-caddy.json uses internal issuance for gateway and app, but
# mounts identity-web.pem for the issuer. Never try alternate authorities.
# On every boot the issuer can be ready well before these jobs. Active
# includes the selected units' ExecStartPost native readiness checks.
# Observe only; never start units, inject a new policy, or retry a login.
await_search_services() {
    local service
    local -a services=(auth-gateway searxng searxng-web)
    case $1 in searxng) :;; searxng-mail) services+=(mail);; *) return 1;; esac
    for service in "${services[@]}"; do
        until timeout 5 systemctl is-active --quiet "p0v3-vm-$service.service"; do (( SECONDS < deadline )) || return 1; sleep 2; done
    done
}
if [[ ${6:-} == searxng || ${6:-} == searxng-mail || ${6:-} == prometheus || ${6:-} == qbittorrent ]]; then
    app_host=websearch.p0.home.arpa
    [[ $6 != prometheus ]] || app_host=prometheus.p0.home.arpa
    [[ $6 != qbittorrent ]] || app_host=qbittorrent.p0.home.arpa
    root=$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt
    end=$((SECONDS + 120))
    until [[ -f $root && ! -L $root && -s $root && $(stat -c %s -- "$root") -le 8192 ]]; do
        (( SECONDS < end )) || exit 1
        sleep 1
    done
    cp -- "$root" "$private/caddy-ca.pem"
    printf '%s\n' "$leaf" > "$private/public-pins"
    for name in keycloak-auth.p0.home.arpa "$app_host"; do
        until chain=$(timeout 8 openssl s_client -connect "$ip:443" -servername "$name" \
            -verify_hostname "$name" -verify_return_error -CAfile "$private/caddy-ca.pem" \
            -no-CApath -no-CAstore </dev/null); do
            (( SECONDS < end )) || exit 1
            sleep 2
        done
        # verify_hostname alone can accept a wildcard or a CN.
        printf '%s\n' "$chain" | openssl x509 -noout -ext subjectAltName |
            tail -n +2 | tr ',' '\n' | awk -v san="DNS:$name" '$1 == san { found=1 } END { exit !found }'
        pin=$(printf '%s\n' "$chain" | openssl x509 -outform DER | sha256sum)
        [[ ${pin%% *} =~ ^[a-f0-9]{64}$ ]]
        printf '%s\n' "${pin%% *}" >> "$private/public-pins"
        unset chain
    done
    cat -- "$private/caddy-ca.pem" >> "$private/public-pins"
    public_pins=("$private/public-pins")
    if [[ $6 == prometheus ]]; then
        for service in auth-gateway prometheus mail; do
            until timeout 5 systemctl is-active --quiet "p0v3-vm-$service.service"; do (( SECONDS < deadline )) || exit 1; sleep 2; done
        done
        config=$(timeout 5 podman --remote=false inspect --type container --format '{{range .Mounts}}{{if and (eq .Destination "/etc/prometheus/prometheus.yml") (not .RW)}}{{println .Source}}{{end}}{{end}}' p0v3-vm-prometheus)
        [[ $config == /* && $config != *$'\n'* && -f $config && ! -L $config && $(stat -c %s "$config") -le 65536 ]]
        config_pin=$(sha256sum < "$config"); config_pin=${config_pin%% *}
        [[ $config_pin == 3d0c70e81be5abcb9c1c3b6f057bde17318eb3c73b2ac0ee1a10d3535d6ef68d ]]
        seed=$site/site-render/slots/prometheus-excluded-sub
        [[ -f $seed && ! -L $seed && $(stat -c '%u:%g:%a:%h:%s' "$seed") == 0:0:400:1:32 ]]
        h=$(od -An -v -N16 -tx1 "$seed" | tr -d '[:space:]'); v=$(( (16#${h:16:1} & 3) | 8 ))
        {
            printf '%s-%s-4%s-%x%s-%s\n' "${h:0:8}" "${h:8:4}" "${h:13:3}" "$v" "${h:17:3}" "${h:20:12}"
            openssl x509 -in "$site/pki/mail/cert.pem" -outform DER | sha256sum | cut -c1-64
            sha256sum < "$site/inputs/mail-ca.pem" | cut -c1-64
            printf '%s\n' "$config_pin"
            if [[ $phase == first-use ]]; then
                for slot in issuer mailbox; do
                    /usr/libexec/p0/owner-access "prometheus-excluded-$slot" "$private/actor"
                    expected=metricsvisitor; [[ $slot != mailbox ]] || expected+=@p0.home.arpa
                    { IFS= read -r login && IFS= read -r pass && ! IFS= read -r extra &&
                        [[ -z $extra && $login == "login=$expected" && $pass =~ ^initial-password=[a-f0-9]{64}$ ]]; } < "$private/actor" || exit 1
                    printf '%s\n' "${pass#initial-password=}"; unset pass; rm -- "$private/actor"
                done
            fi
        } > "$private/metrics"
    elif [[ $6 != qbittorrent ]]; then
        await_search_services "$6"
        mark search-ready
    fi
    if [[ $6 == searxng-mail || ( ( $6 == prometheus || $6 == qbittorrent ) && $phase == first-use ) ]]; then
        [[ $phase == first-use && $(/usr/libexec/p0/site-commission value "$site" owner-mail) == private-delivery ]]
        mail_ip=$(timeout 5 podman --remote=false inspect --type container --format '{{with index .NetworkSettings.Networks "p0v3-vm-net-identity-mail"}}{{.IPAddress}}{{end}}' p0v3-vm-mail)
        private_ipv4 "$mail_ip"
        mail_ca=$site/inputs/mail-ca.pem
        chain=$(timeout 10 openssl s_client -connect "$mail_ip:2993" -servername mail -verify_hostname mail -verify_return_error -CAfile "$mail_ca" -no-CApath -no-CAstore </dev/null)
        pin=$(printf '%s\n' "$chain" | openssl x509 -outform DER | sha256sum); unset chain
        [[ $pin == "$(openssl x509 -in "$site/pki/mail/cert.pem" -outform DER | sha256sum)" ]]
        /usr/libexec/p0/owner-access mail "$private/mail-owner"
        {
            { IFS= read -r login && IFS= read -r password && ! IFS= read -r extra &&
              [[ -z $extra && $login == login=labowner@p0.home.arpa && $password =~ ^initial-password=[a-f0-9]{64}$ ]]; } || exit 1
            printf '%s\n%s\n' "${password#initial-password=}" "${pin%% *}"; unset password
            cat -- "$mail_ca"
        } < "$private/mail-owner" > "$private/mail-handoff"
        rm -- "$private/mail-owner"
        public_pins+=("$mail_ip" "$private/mail-handoff")
    fi
    if [[ $6 == prometheus ]]; then
        [[ $phase == first-use ]] || public_pins+=('' '')
        public_pins+=("$private/metrics")
    fi
fi
# Only classify messages from the selected container for this boot. Do not copy the
# journal out: OAuth events may include session IDs, redirect URIs and client data.
# These labels are diagnostics, never success assertions.
if [[ ${6:-} != forgejo && ${6:-} != sogo && ${6:-} != grafana && ${6:-} != qbittorrent ]]; then
(
    journalctl -b -f -q -n 0 -o cat CONTAINER_NAME=p0v3-vm-keycloak | while IFS= read -r line; do
        case $line in
            *'permission denied for table '*|*'permission denied for sequence '*) mark kc-db-permission;;
            *'Read-only file system'*) mark kc-readonly;;
            *'type="CODE_TO_TOKEN_ERROR"'*'error="invalid_code"'*) mark kc-invalid-code;;
            *'type="CODE_TO_TOKEN_ERROR"'*'error="invalid_client_credentials"'*) mark kc-invalid-client;;
            *'type="CODE_TO_TOKEN_ERROR"'*) mark kc-token-error;;
            *'org.keycloak.services.error.KeycloakErrorHandler'*|*'KC-SERVICES'*'Failed to'*) mark kc-service-error;;
            *'PSQLException:'*) mark kc-postgres-error;;
        esac
    done
) &
fi
if [[ ${6:-} == qbittorrent ]]; then
    # Native protocol closes before any browser worker or relay. Recovery
    # writes are rejected by both ends of the dedicated actor protocol.
    timeout -k 2 "$5" /usr/bin/python3 -IB "$qbt_actor" "$phase" "$site_id" "$policy_hash" "$subject" "$leaf"
fi
mark relay
/usr/bin/perl - "$port" "$ip" "$private/handoff" "$op" "${public_pins[@]}" <<'PERL'
use strict;
use warnings;
use Fcntl qw(F_GETFL F_SETFL O_NONBLOCK);
use Errno qw(EAGAIN EWOULDBLOCK EINTR);
use IO::Select;
use IO::Socket::INET;
use Socket qw(SHUT_WR);
$SIG{PIPE} = 'IGNORE';
my ($port, $ip, $handoff, $kind, $public_pins, $mail_ip, $mail_handoff, $metrics) = @ARGV;
$kind //= 'H'; # legacy raw PTY test
if (defined $metrics) {
    die unless defined $public_pins && ($kind eq 'I' || $kind eq 'V');
    if ($kind eq 'V') {
        die unless defined($mail_ip) && $mail_ip eq '' && defined($mail_handoff) && $mail_handoff eq '';
        undef $mail_ip; undef $mail_handoff;
    } else { die unless defined($mail_ip) && length($mail_ip) && defined($mail_handoff) && length($mail_handoff); }
}
my %prefix = (H => qr/[0-9a-f]{64}\n/, I => qr/[0-9a-f]{64}\n[0-9a-f-]{36}\n(?:[0-9a-f]{64}\n){2}/,
              V => qr/[0-9a-f-]{36}\n(?:[0-9a-f]{64}\n){2}/);
my $cert = qr/-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+\/=]+\n)+-----END CERTIFICATE-----\n/;
my $wiki = $kind eq 'W' || $kind eq 'X';
my $alerts = $kind eq 'Y' || $kind eq 'Z';
my $ntfy = $kind eq 'N' || $kind eq 'R';
my $seafile = $kind eq 'S' || $kind eq 'T';
my $forgejo = $kind eq 'J' || $kind eq 'K';
my $sogo = $kind eq 'G' || $kind eq 'B';
my $grafana = $kind eq 'E' || $kind eq 'U';
die if ($forgejo || $sogo) && (defined($public_pins) || defined($mail_ip) || defined($mail_handoff));
if ($kind eq 'W' || $kind eq 'N' || $kind eq 'Y' || $kind eq 'S' || $kind eq 'E') { die unless defined($public_pins) && !defined($mail_ip) && !defined($mail_handoff); $mail_ip = $public_pins; undef $public_pins; }
die if $kind eq 'U' && (defined($public_pins) || defined($mail_ip) || defined($mail_handoff));
my $expected_prefix = ($wiki || $ntfy || $alerts || $seafile || $forgejo || $sogo || $grafana) ? qr/(?!)/ : ($prefix{$kind} or die);
open my $wire, '+<:raw', $port or die;
my $chunk = 16384;
sub emit {
    my ($op, $id, $payload) = @_;
    $payload //= '';
    my $msg = pack('aNN', $op, $id, length($payload)) . $payload;
    while (length $msg) {
        my $n = syswrite($wire, $msg);
        next if !defined($n) && $! == EINTR;
        die unless $n;
        substr($msg, 0, $n, '');
    }
}
sub take {
    my ($len) = @_;
    my $buf = '';
    while (length($buf) < $len) {
        my $n = sysread($wire, $buf, $len - length($buf), length($buf));
        next if !defined($n) && $! == EINTR;
        die unless $n;
    }
    return $buf;
}
{
    open my $in, '<:raw', $handoff or die;
    unlink $handoff or die;
    my $data = do {local $/; <$in>};
    die unless defined($data) && length($data) <= $chunk;
    my $extra = $kind eq 'W' ? qr/(?:[a-f0-9]{64}\n){7}$cert/ : qr//;
    if ($grafana) {
        my $id = qr/[a-f0-9-]{36}\n/;
        my $hex = qr/[a-f0-9]{64}\n/;
        my $digits = qr/[1-9][0-9]{0,12}\n/;
        my $stamp = qr/[1-9][0-9]{9}(?:\.[0-9]{1,9})?\n/;
        my $initial = $kind eq 'E' ? $hex : qr//;
        my $grants = $kind eq 'E' ? qr/(?:$hex){4}/ : qr//;
        my $actor = qr/[a-z][a-z0-9]{2,23}\n$digits$digits$hex$initial/;
        die unless $data =~ /\A$id(?:$hex){4}(?:$id){2}[1-9][0-9]{9}\n$stamp$stamp(?:$actor){2}$cert$cert$hex$cert$grants\z/;
    }
    elsif ($sogo) {
        my $people = $kind eq 'G' ? qr/(?:[a-f0-9]{64}\n){2}/ : qr//;
        die unless $data =~ /\A[a-f0-9-]{36}\n(?:[a-f0-9]{64}\n){2}$cert$people\z/;
    }
    elsif ($forgejo) {
        my $people = $kind eq 'J' ? qr/login=fjowner\ninitial-password=[ -~]{64}\nlogin=fjcollab\ninitial-password=[ -~]{64}\nlogin=fjvisitor\ninitial-password=[ -~]{64}\n/ : qr//;
        die unless $data =~ /\A[a-f0-9-]{36}\n(?:[a-f0-9]{64}\n){2}$cert$people\z/;
    }
    elsif ($seafile) { die unless $data =~ /\A(?:[A-Za-z0-9+\/=\-]+\n){17,26}\z/; }
    elsif ($ntfy) { die unless length($data) > 0; } # host authenticates and bounds decompressed NTFY1 packet
    elsif ($alerts) {
        my $initial = $kind eq 'Y' ? qr/(?:[a-f0-9]{64}\n){5}$cert/ : qr//;
        die unless $data =~ /\A[a-f0-9-]{36}\n(?:[a-f0-9]{64}\n){6}[a-f0-9-]{36}\n[A-Za-z0-9+\/=]{1,5464}\n(?:[a-f0-9-]{36}\n){2}$cert$cert$initial\z/;
    }
    elsif ($wiki) { die unless $data =~ /\A[a-f0-9-]{36}\n(?:[a-f0-9]{64}\n){3}(?:[a-f0-9-]{36}\n){3}$cert$cert$extra\z/; }
    else { die unless $data =~ /\A(?:$expected_prefix)[0-9a-f-]{36}\n-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+\/=\n]+-----END CERTIFICATE-----\n?\z/; }
    emit($kind, 0, $data);
}
if (defined $public_pins) {
    die unless $kind eq 'I' || $kind eq 'V';
    open my $in, '<:raw', $public_pins or die;
    unlink $public_pins or die;
    my $data = do {local $/; <$in>};
    die unless defined($data) && length($data) <= $chunk &&
        $data =~ /\A(?:[a-f0-9]{64}\n){3}-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+\/=]+\n)+-----END CERTIFICATE-----\n?\z/;
    emit('P', 0, $data);
}
if (defined $mail_handoff) {
    die unless $kind eq 'I' && defined($public_pins) && defined($mail_ip);
    open my $in, '<:raw', $mail_handoff or die; unlink $mail_handoff or die;
    my $data = do {local $/; <$in>};
    die unless length($data) <= $chunk && $data =~ /\A(?:[a-f0-9]{64}\n){2}-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+\/=]+\n)+-----END CERTIFICATE-----\n?\z/;
    emit('A', 0, $data);
}
if (defined $metrics) {
    open my $in, '<:raw', $metrics or die; unlink $metrics or die;
    my $data = do {local $/; <$in>};
    my $n = $kind eq 'I' ? 5 : 3;
    die unless defined($data) && length($data) <= $chunk && $data =~ /\A[a-f0-9-]{36}\n(?:[a-f0-9]{64}\n){$n}\z/;
    emit('Q', 0, $data);
}
my $mail_opened = 0;
my $read = IO::Select->new($wire);
my $write = IO::Select->new();
my (%stream, %by_fd);
my $last = 0;
sub drop {
    my ($id, $reset) = @_;
    my $s = delete $stream{$id} or return;
    my $sock = $s->{sock};
    $read->remove($sock);
    $write->remove($sock);
    delete $by_fd{fileno($sock)};
    close $sock;
    emit('R', $id) if $reset;
}
sub written {
    my ($id, $s) = @_;
    return if length($s->{out});
    $write->remove($s->{sock});
    return unless $s->{tx_eof};
    shutdown($s->{sock}, SHUT_WR);
    drop($id, 0) if $s->{rx_eof};
}
while (1) {
    my ($rs, $ws) = IO::Select->select($read, $write, undef);
    next unless defined $rs;
    # Process existing sockets before opening new ones, so recycled fd numbers
    # cannot be confused with dead sockets in this batch's select results.
    for my $sock (@$ws) {
        my $id = $by_fd{fileno($sock)};
        my $s = $stream{$id};
        my $n = syswrite($sock, $s->{out});
        next if !defined($n) && ($! == EINTR || $! == EAGAIN || $! == EWOULDBLOCK);
        if (!$n) { drop($id, 1); next }
        substr($s->{out}, 0, $n, '');
        written($id, $s);
    }
    my $wire_ready = 0;
    for my $sock (@$rs) {
        next unless defined fileno($sock);
        if (fileno($sock) == fileno($wire)) { $wire_ready = 1; next }
        my $id = $by_fd{fileno($sock)};
        my $n = sysread($sock, my $bytes, $chunk);
        if (!defined($n)) {
            next if $! == EINTR || $! == EAGAIN || $! == EWOULDBLOCK;
            drop($id, 1);
        } elsif (!$n) {
            my $s = $stream{$id};
            $read->remove($sock);
            $s->{rx_eof} = 1;
            emit('F', $id);
            drop($id, 0) if $s->{tx_eof} && !length($s->{out});
        } else { emit('D', $id, $bytes) }
    }
    next unless $wire_ready;
    my ($op, $id, $len) = unpack('aNN', take(9));
    die unless $id && $op =~ /\A[OMDFR]\z/ && ($op eq 'D' ? ($len && $len <= $chunk) : !$len);
    my $bytes = take($len);
    if ($op eq 'O' || $op eq 'M') {
        die unless $id > $last;
        if ($op eq 'M') {
            die unless defined($mail_ip) && (defined($mail_handoff) || $kind =~ /\A[WNYSE]\z/);
            die if ++$mail_opened > ($kind eq 'S' ? 6 : $kind eq 'W' ? 3 : ($kind =~ /\A[NYE]\z/ || defined($metrics)) ? 2 : 1);
        }
        $last = $id;
        my $sock = keys(%stream) < 24 && IO::Socket::INET->new(
            PeerAddr => ($op eq 'M' ? $mail_ip : $ip), PeerPort => ($op eq 'M' ? 2993 : 443), Proto => 'tcp', Timeout => 2);
        if (!$sock || !fcntl($sock, F_SETFL, fcntl($sock, F_GETFL, 0) | O_NONBLOCK)) {
            emit('R', $id);
            next;
        }
        $stream{$id} = {sock => $sock, out => '', tx_eof => 0, rx_eof => 0};
        $by_fd{fileno($sock)} = $id;
        $read->add($sock);
    } else {
        die if $id > $last;
        my $s = $stream{$id} or next; # late traffic crossing a reset
        if ($op eq 'R') { drop($id, 0) }
        elsif ($s->{tx_eof}) { drop($id, 1) }
        elsif ($op eq 'F') { $s->{tx_eof} = 1; written($id, $s) }
        else {
            if (length($s->{out}) + $len > 1048576) { drop($id, 1); next }
            $s->{out} .= $bytes;
            $write->add($s->{sock});
        }
    }
}
PERL

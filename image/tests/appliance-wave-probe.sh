#!/bin/bash
# Disposable no-NIC diagnostic only; this file never enters a release image.
set -Eeuo pipefail
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
phase=$1
site=/var/lib/p0
active=$(<"$site/active")
[[ $active =~ ^[0-9a-f]{64}$ ]]
manifest=$site/bundles/$active/bundle.json
[[ $(sha256sum "$manifest" | cut -d ' ' -f 1) == "$active" ]]
sequence_field='"sequence"[[:space:]]*:[[:space:]]*([0-9]+)'
[[ $(<"$manifest") =~ $sequence_field ]]
sequence=${BASH_REMATCH[1]}

inside() {
    local id=$1 pid
    shift
    systemctl is-active --quiet "p0-slice-$id.service"
    if [[ $id == caddy ]]; then
        [[ $(podman port p0-slice-caddy 8080/tcp) == '127.0.0.1:8080' ]]
        timeout 8 "$@"   # Exercise the actual guest loopback publication.
        return
    fi
    [[ -z $(podman port "p0-slice-$id") ]]
    pid=$(podman inspect --format '{{.State.Pid}}' "p0-slice-$id")
    [[ $pid =~ ^[1-9][0-9]+$ ]]
    timeout 8 nsenter "--net=/proc/$pid/ns/net" -- "$@"
}
http() {
    local id=$1 port=$2 uri=$3 payload=${4:-} type=${5:-application/json} raw
    # Expansion is intentionally inside the guest's namespace shell.
    # shellcheck disable=SC2016
    raw=$(inside "$id" /bin/bash -euc '
        exec 5<>"/dev/tcp/127.0.0.1/$1"
        if [[ -n $3 ]]; then
            printf "POST %s HTTP/1.0\r\nHost: localhost\r\nContent-Type: %s\r\nContent-Length: %s\r\n\r\n%s" "$2" "$4" "${#3}" "$3" >&5
        else
            printf "GET %s HTTP/1.0\r\nHost: localhost\r\n\r\n" "$2" >&5
        fi
        tr -d "\r" <&5
    ' bash "$port" "$uri" "$payload" "$type")
    [[ $raw =~ ^HTTP/1\.[01]\ 20[0-9]\  ]] || { printf 'Unexpected HTTP for %s %s: %s\n' "$id" "$uri" "${raw%%$'\n'*}" >&2; return 1; }
    printf '%s\n' "${raw#*$'\n\n'}"
}
valkey() { podman exec p0-slice-valkey valkey-cli --raw "$@"; }
[[ $(podman inspect --format '{{.State.Health.Status}}' p0-slice-caddy) == healthy ]]
[[ $(podman inspect --format '{{.State.Health.Status}}' p0-slice-valkey) == healthy && $(valkey PING) == PONG ]]
response=$(http caddy 8080 /)
if [[ $phase == w1 || $phase == seed ]]; then
    [[ $(valkey EXISTS p0-wave-value) == 0 ]]
    witness=$(od -An -N32 -v -tx1 /dev/urandom | tr -d '[:space:]')
    [[ $(printf %s "$witness" | podman exec -i p0-slice-valkey valkey-cli --raw -x SET p0-wave-value) == OK ]]
fi
[[ $(valkey STRLEN p0-wave-value) == 64 ]]
valkey_digest=$(valkey GET p0-wave-value | tr -d '\n' | sha256sum | cut -d ' ' -f 1)

[[ $(podman inspect --format '{{.HostConfig.NetworkMode}}' p0-slice-memcached) == none ]]
[[ -z $(podman port p0-slice-memcached) ]]
cache=$(inside memcached /bin/bash -euc '
    exec 5<>/dev/tcp/127.0.0.1/11211
    printf "get p0-wave\r\nset p0-wave 0 300 7\r\nfixture\r\nget p0-wave\r\nquit\r\n" >&5
    tr -d "\r" <&5
')
[[ $cache == $'END\nSTORED\nVALUE p0-wave 0 7\nfixture\nEND' ]]
printf '%s\n' 'FUNCTION memcached SET/GET passed; empty before first write on every boot'

# Signed update wave 2: real bridge DNS + scrapes, an Alertmanager silence, and a historical PromQL sample.
if [[ $sequence -ge 2 ]]; then
    [[ $(http node-exporter 9100 /metrics) == *node_uname_info* ]]
    query() { http prometheus 9090 "/api/v1/query?query=up${1:-}"; }
    if [[ $phase == w2 || $phase == seed ]]; then
        stamp=
        sample_pattern='"value":\[([0-9]+(\.[0-9]+)?),"1"\]'
        for _ in {1..15}; do
            if [[ $(query) =~ $sample_pattern ]]; then stamp=${BASH_REMATCH[1]}; break; fi
            sleep 1
        done
        [[ -n $stamp ]]
        start=$(date -u +%FT%TZ)
        end=$(date -u -d '+4 hours' +%FT%TZ)
        payload='{"matchers":[{"name":"case","value":"appliance-test","isRegex":false}],"startsAt":"'"$start"'","endsAt":"'"$end"'","createdBy":"local-smoke","comment":"retained-alertmanager-silence"}'
        reply=$(http alertmanager 9093 /api/v2/silences "$payload")
        [[ $reply =~ \"silenceID\":\"([a-f0-9-]{36})\" ]]
        [[ $(valkey SET p0-wave-prom-time "$stamp") == OK ]]
        [[ $(valkey SET p0-wave-alert-id "${BASH_REMATCH[1]}") == OK ]]
    fi
    stamp=$(valkey GET p0-wave-prom-time)
    silence=$(valkey GET p0-wave-alert-id)
    [[ $stamp =~ ^[0-9]+(\.[0-9]+)?$ && $silence =~ ^[a-f0-9-]{36}$ ]]
    samples=$(query "&time=$stamp")
    [[ $samples == *'"job":"node"'* && $samples == *',"1"]'* ]]
    [[ $(http alertmanager 9093 "/api/v2/silence/$silence") == *retained-alertmanager-silence* ]]
    discovered=false
    for _ in {1..10}; do
        if [[ $(http prometheus 9090 /api/v1/alertmanagers) == *'http://alertmanager:9093/api/v2/alerts'* ]]; then
            discovered=true; break
        fi
        sleep 1
    done
    [[ $discovered == true ]]
    printf 'FUNCTION node metrics, Prometheus scrape/time=%s and Alertmanager silence=%s passed\n' "$stamp" "$silence"
fi

# Wave 3: actual Alloy-to-Loki ingestion and ntfy notification cache.
if [[ $sequence -ge 3 ]]; then
    if [[ $phase == w3 || $phase == seed ]]; then
        stamp_ns=$(date +%s%N)
        [[ $stamp_ns =~ ^[0-9]{19}$ ]]
        payload='{"streams":[{"stream":{"job":"p0-wave"},"values":[["'"$stamp_ns"'","restorable-alloy-log"]]}]}'
        http alloy 3500 /loki/api/v1/push "$payload" >/dev/null
        http ntfy 8080 /p0-wave restorable-ntfy-message text/plain >/dev/null
        [[ $(valkey SET p0-wave-loki-time "$stamp_ns") == OK ]]
    fi
    stamp_ns=$(valkey GET p0-wave-loki-time)
    [[ $stamp_ns =~ ^[0-9]{19}$ ]]
    found=false
    for _ in {1..12}; do
        reply=$(http loki 3100 "/loki/api/v1/query_range?query=%7Bjob%3D%22p0-wave%22%7D&start=$((stamp_ns-1000000000))&end=$((stamp_ns+1000000000))")
        if [[ $reply == *restorable-alloy-log* ]]; then found=true; break; fi
        sleep 1
    done
    [[ $found == true ]]
    [[ $(http ntfy 8080 '/p0-wave/json?poll=1&since=all') == *restorable-ntfy-message* ]]
    printf 'FUNCTION Alloy ingestion through Loki and ntfy cached publish/poll passed; log time=%s\n' "$stamp_ns"
fi

# Wave 4: read-only datasource provisioning; Grafana queries the retained Prometheus sample.
if [[ $sequence -ge 4 ]]; then
    [[ $(http grafana 3000 /api/datasources/uid/p0-prom) == *'http://prometheus:9090'* ]]
    [[ $(http grafana 3000 "/api/datasources/proxy/uid/p0-prom/api/v1/query?query=up&time=$stamp") == *',"1"]'* ]]
    [[ -s $site/state/grafana/grafana.db ]]
    printf '%s\n' 'FUNCTION Grafana provisioned datasource returned a real retained Prometheus sample'
fi

grep '^MemAvailable:' /proc/meminfo
sync -f "$site"
printf 'P0-WAVE %s %s %s %s %s %s\n' "$phase" "$(<"$site/site-id")" "$sequence" "$active" "$valkey_digest" "$response"

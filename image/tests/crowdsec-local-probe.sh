#!/bin/bash
# Synthetic local log -> pinned CrowdSec engine -> authenticated read-only native decision API.
set -Eeuo pipefail
umask 077
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
name=p0-slice-crowdsec
state=/var/lib/p0/state/crowdsec
[[ $(podman inspect --format '{{.HostConfig.NetworkMode}} {{.Config.User}}' "$name") == 'none 10000:10000' ]]
[[ -z $(podman port "$name") ]]
pid=$(podman inspect --format '{{.State.Pid}}' "$name")
[[ $pid =~ ^[1-9][0-9]+$ ]]
secret=$(<"$state/reader-key")
[[ $secret =~ ^[a-zA-Z0-9_-]{24,128}$ ]]
request() {
    local method=$1 route=$2 token=${3:-} raw
    raw=$({
        printf '%s %s HTTP/1.0\r\nHost: localhost:8087\r\nUser-Agent: p0-offline-decision-probe/1\r\nConnection: close\r\n' "$method" "$route"
        [[ -z $token ]] || printf 'X-Api-Key: %s\r\n' "$token"
        [[ $method == GET ]] || printf 'Content-Type: application/json\r\nContent-Length: 2\r\n'
        printf '\r\n'
        [[ $method == GET ]] || printf '{}'
    } | timeout 5 nsenter --net="/proc/$pid/ns/net" /bin/bash -ec '
        exec 7<>/dev/tcp/127.0.0.1/8087
        head -c 512 >&7
        head -c 8193 <&7 | tr -d "\r"
    ')
    [[ ${#raw} -le 8192 && $raw =~ ^HTTP/1\.[01]\ ([0-9]{3})\  ]]
    status=${BASH_REMATCH[1]}
    body=${raw#*$'\n\n'}
}
watched=198.51.100.19
benign=198.51.100.20
query="/v1/decisions?ip=$watched"
request GET "$query"
[[ $status == 403 ]]
request GET "$query" 00000000000000000000000000000000
[[ $status == 403 ]]
request POST /v1/alerts "$secret"
[[ $status =~ ^(401|403)$ ]]
if [[ $1 == crowd-origin ]]; then
    request GET "$query" "$secret"
    [[ $status == 200 && ( $body == null || $body == '[]' ) ]]
    # Give the real file tailer time to follow the initially empty file.
    sleep 2
    now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    for _ in {1..4}; do
        printf '%s %s 401 GET /fixture\n%s %s 200 GET /fixture\n' "$now" "$watched" "$now" "$benign"
    done >> "$state/logs/http.log"
elif [[ $1 != crowd-retained ]]; then
    exit 2
fi
seen=false
for _ in {1..14}; do
    request GET "$query" "$secret"
    [[ $status == 200 ]]
    if [[ $body == *'"scenario":"p0/fixture-http-burst"'* && $body == *'"type":"ban"'* && $body == *'"value":"198.51.100.19"'* ]]; then
        seen=true
        break
    fi
    sleep 1
done
[[ $seen == true ]]
request GET "/v1/decisions?ip=$benign" "$secret"
[[ $status == 200 && ( $body == null || $body == '[]' ) ]]
printf 'P0-CROWDSEC %s local synthetic decision, benign control and unauthorized/read-only denials\n' "$1"

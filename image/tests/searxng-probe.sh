#!/bin/bash
# Test-only local authenticated search, no document/content import from the host.
set -Eeuo pipefail
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
phase=$1
state=/var/lib/p0/state/searxng
systemctl is-active --quiet p0-slice-searxng.service
[[ $(podman inspect --format '{{.HostConfig.NetworkMode}}' p0-slice-searxng) == none ]]
[[ -z $(podman port p0-slice-searxng) ]]
[[ $(stat -c '%u:%a' "$state/fixture-password" "$state/search/documents.db") == $'0:600\n10000:400' ]]
mounts=$(podman inspect --format '{{range .Mounts}}{{.Destination}} {{.RW}}{{end}}' p0-slice-searxng)
[[ $mounts == '/p0/search false' ]]
pid=$(podman inspect --format '{{.State.Pid}}' p0-slice-searxng)
[[ $pid =~ ^[1-9][0-9]+$ ]]
pw=$(<"$state/fixture-password")
[[ $pw =~ ^[a-f0-9]{64}$ ]]
request() {
    local uri=$1 token=${2:-} response
    response=$(
        {
            printf 'GET %s HTTP/1.0\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n' "$uri"
            [[ -z $token ]] || printf 'Authorization: Basic %s\r\n' "$token"
            printf '\r\n'
        } | timeout 8 nsenter "--net=/proc/$pid/ns/net" /bin/bash -ec '
            exec 5<>/dev/tcp/127.0.0.1/8080
            cat >&5
            head -c 65537 <&5 | tr -d "\r"
        '
    )
    [[ ${#response} -le 65536 && $response =~ ^HTTP/1\.[01]\ ([0-9]{3})\  ]]
    status=${BASH_REMATCH[1]}
    reply=${response#*$'\n\n'}
}
request '/search?q=otter&format=json'
[[ $status == 401 && $reply != *'Otter habitat'* ]]
wrong=$(printf 'p0search:wrong' | base64 -w0)
request '/search?q=otter&format=json' "$wrong"
[[ $status == 401 && $reply != *'Otter habitat'* ]]
token=$(printf 'p0search:%s' "$pw" | base64 -w0)
request '/search?q=otter&format=json' "$token"
[[ $status == 200 && $reply == *'Otter habitat'* && $reply == *'Otter astronomy'* && $reply != *'Alpine botany'* ]]
request '/search?q=alpine&format=json' "$token"
[[ $status == 200 && $reply == *'Alpine botany'* && $reply != *'Otter habitat'* ]]
corpus=$(sha256sum "$state/search/documents.db" | cut -d ' ' -f1)
printf 'P0-SEARCH %s %s\n' "$phase" "$corpus"

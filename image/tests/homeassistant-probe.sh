#!/bin/bash
# Test-only native local account and synthetic input_boolean. No environment or argv credentials.
set -Eeuo pipefail
umask 077
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
phase=$1
site=/var/lib/p0
actor=$site/homeassistant-test-refresh
systemctl is-active --quiet p0-slice-homeassistant.service
[[ $(podman inspect --format '{{.HostConfig.NetworkMode}}' p0-slice-homeassistant) == none ]]
[[ -z $(podman port p0-slice-homeassistant) ]]
pid=$(podman inspect --format '{{.State.Pid}}' p0-slice-homeassistant)
[[ $pid =~ ^[1-9][0-9]+$ ]]
request() {
    local method=$1 uri=$2 body=${3:-} type=${4:-application/json} bearer=${5:-} response
    response=$(
        {
            printf '%s %s HTTP/1.0\r\nHost: 127.0.0.1:8123\r\nConnection: close\r\n' "$method" "$uri"
            if [[ -n $body ]]; then printf 'Content-Type: %s\r\nContent-Length: %s\r\n' "$type" "${#body}"; fi
            if [[ -n $bearer ]]; then printf 'Authorization: Bearer %s\r\n' "$bearer"; fi
            printf '\r\n%s' "$body"
        } | timeout 8 nsenter "--net=/proc/$pid/ns/net" /bin/bash -ec '
            exec 5<>/dev/tcp/127.0.0.1/8123
            cat >&5
            head -c 65537 <&5 | tr -d "\r"
        '
    )
    [[ ${#response} -le 65536 && $response =~ ^HTTP/1\.[01]\ ([0-9]{3})\  ]]
    status=${BASH_REMATCH[1]}
    reply=${response#*$'\n\n'}
}
require_status() {
    [[ $status == "$1" ]] || { printf 'Home Assistant unexpected HTTP %s (expected %s)\n' "$status" "$1" >&2; return 1; }
}
json_type=application/json
form=application/x-www-form-urlencoded
client=http%3A%2F%2F127.0.0.1%3A8123%2F
if [[ $phase == origin ]]; then
    [[ ! -e $actor ]]
    pw=$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')
    request POST /api/onboarding/users '{"client_id":"http://127.0.0.1:8123/","name":"P0 Fixture","username":"p0operator","password":"'"$pw"'","language":"en"}'
    require_status 200
    pat='"auth_code"[[:space:]]*:[[:space:]]*"([A-Za-z0-9._-]{16,512})"'
    [[ $reply =~ $pat ]]
    code=${BASH_REMATCH[1]}
    request POST /auth/token "grant_type=authorization_code&code=$code&client_id=$client" "$form"
    require_status 200
    pat='"refresh_token"[[:space:]]*:[[:space:]]*"([A-Za-z0-9._-]{16,512})"'
    [[ $reply =~ $pat ]]
    printf '%s\n' "${BASH_REMATCH[1]}" > "$actor"
fi
refresh=$(<"$actor")
[[ $refresh =~ ^[A-Za-z0-9._-]{16,512}$ ]]
request POST /auth/token "grant_type=refresh_token&refresh_token=$refresh&client_id=$client" "$form"
require_status 200
pat='"access_token"[[:space:]]*:[[:space:]]*"([A-Za-z0-9._-]{16,1024})"'
[[ $reply =~ $pat ]]
bearer=${BASH_REMATCH[1]}
ent=/api/states/input_boolean.fixture
request GET "$ent"
require_status 401
if [[ $phase == origin ]]; then
    request GET "$ent" '' "$json_type" "$bearer"
    require_status 200
    [[ $reply =~ \"state\"[[:space:]]*:[[:space:]]*\"off\" ]]
    request POST /api/services/input_boolean/turn_on '{"entity_id":"input_boolean.fixture"}' "$json_type" "$bearer"
    require_status 200
fi
# The HTTP API can start before the input_boolean entity is registered.
for ((attempt=0; attempt<24; attempt++)); do
    request GET "$ent" '' "$json_type" "$bearer"
    [[ $status == 404 ]] || break
    sleep 1
done
require_status 200
[[ $reply =~ \"state\"[[:space:]]*:[[:space:]]*\"on\" ]]
printf 'P0-HOMEASSISTANT %s %s %s %s\n' "$phase" "$(<"$site/site-id")" "$(<"$site/active")" switch-on

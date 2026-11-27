#!/bin/bash
# Test-only native DoneTick actors. Passwords, JWTs and HTTP bodies never go to argv or serial.
set -Eeuo pipefail
umask 077
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
phase=$1
site=/var/lib/p0
state=$site/state/donetick
actors=$state/test-actors
systemctl is-active --quiet p0-slice-donetick.service
[[ $(podman inspect --format '{{.HostConfig.NetworkMode}}' p0-slice-donetick) == none ]]
[[ -z $(podman port p0-slice-donetick) ]]
pid=$(podman inspect --format '{{.State.Pid}}' p0-slice-donetick)
[[ $pid =~ ^[1-9][0-9]+$ ]]
[[ $(stat -c '%u:%a' "$state" "$state/selfhosted.yaml") == $'0:700\n10000:600' ]]

request() {
    local method=$1 uri=$2 token=${3:-} body=${4:-} response
    response=$(
        {
            printf '%s %s HTTP/1.0\r\nHost: 127.0.0.1:2021\r\nAccept: application/json\r\n' "$method" "$uri"
            [[ -z $token ]] || printf 'Authorization: Bearer %s\r\n' "$token"
            [[ $method == GET ]] || printf 'Content-Type: application/json\r\nContent-Length: %s\r\n' "${#body}"
            printf '\r\n%s' "$body"
        } | timeout 8 nsenter "--net=/proc/$pid/ns/net" /bin/bash -ec '
            exec 5<>/dev/tcp/127.0.0.1/2021
            cat >&5
            head -c 65537 <&5 | tr -d "\r"
        '
    )
    [[ ${#response} -le 65536 && $response =~ ^HTTP/1\.[01]\ ([0-9]{3})\  ]]
    status=${BASH_REMATCH[1]}
    reply=${response#*$'\n\n'}
}
random_hex() { od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]'; }
if [[ $phase == origin ]]; then
    mkdir -m 0700 "$actors"
    for role in owner outsider; do
        pw=$(random_hex)
        printf '%s\n' "$pw" > "$actors/$role"
        request POST /api/v1/auth/ '' '{"username":"p0-'"$role"'","password":"'"$pw"'","email":"p0-'"$role"'@localhost.invalid","displayName":"Fixture '"$role"'"}'
        [[ $status == 201 ]]
    done
fi
for role in owner outsider; do
    pw=$(<"$actors/$role")
    [[ $pw =~ ^[a-f0-9]{64}$ ]]
    request POST /api/v1/auth/login '' '{"username":"p0-'"$role"'","password":"'"$pw"'"}'
    pattern='"(token|access_token)"[[:space:]]*:[[:space:]]*"([A-Za-z0-9_.-]{24,8192})"'
    [[ $status == 200 && $reply =~ $pattern ]]
    if [[ $role == owner ]]; then owner=${BASH_REMATCH[2]}; else outsider=${BASH_REMATCH[2]}; fi
done
[[ $owner != "$outsider" ]]
if [[ $phase == origin || $phase == mutate ]]; then
    nonce=$(random_hex)
    due=$(date -u +%FT%TZ)
    request POST /api/v1/chores/ "$owner" '{"name":"fixture-'"$nonce"'","frequencyType":"once","assignStrategy":"no_assignee","assignees":[],"isActive":true,"notification":false,"nextDueDate":"'"$due"'"}'
    pattern='"res"[[:space:]]*:[[:space:]]*([1-9][0-9]*)'
    [[ $status =~ ^20[01]$ && $reply =~ $pattern ]]
    id=${BASH_REMATCH[1]}
    request POST "/api/v1/chores/$id/do" "$owner" '{"notes":"complete-'"$nonce"'"}'
    [[ $status =~ ^20[01]$ ]]
    printf '%s %s\n' "$id" "$nonce" > "$actors/$phase.chore"
fi
check_chore() {
    local file=$1 id nonce
    read -r id nonce < "$file"
    [[ $id =~ ^[1-9][0-9]*$ && $nonce =~ ^[a-f0-9]{64}$ ]]
    request GET "/api/v1/chores/$id" "$owner"
    [[ $status == 200 && $reply == *"fixture-$nonce"* ]]
    request GET "/api/v1/chores/$id/history" "$owner"
    [[ $status == 200 && $reply == *"complete-$nonce"* ]]
    request GET /api/v1/chores/ "$outsider"
    [[ $status == 200 ]]
    request GET "/api/v1/chores/$id" "$outsider"
    if [[ ! $status =~ ^(401|403|404)$ || $reply == *"fixture-$nonce"* ]]; then
        printf 'DoneTick non-member response did not pass: HTTP %s\n' "$status" >&2
        return 1
    fi
    request GET "/api/v1/chores/$id" ''
    [[ $status =~ ^(401|403)$ ]]
    printf '%s' "$id:$nonce" | sha256sum | cut -d ' ' -f1
}
original=$(check_chore "$actors/origin.chore")
mutation=absent
if [[ -f $actors/mutate.chore ]]; then mutation=$(check_chore "$actors/mutate.chore"); fi
printf 'P0-DONETICK %s %s %s\n' "$phase" "$original" "$mutation"

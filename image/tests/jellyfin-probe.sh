#!/bin/bash
# Native no-NIC Jellyfin fixture, not an ingress or browser qualification. Curl reads secrets on stdin.
set -Eeuo pipefail
umask 077
shopt -s nocasematch
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
phase=$1
site=/var/lib/p0
state=$site/state/jellyfin
actors=$site/jellyfin-test-actors
systemctl is-active --quiet p0-slice-jellyfin.service
[[ $(podman inspect --format '{{.HostConfig.NetworkMode}}' p0-slice-jellyfin) == none ]]
[[ -z $(podman port p0-slice-jellyfin) ]]
work=$(mktemp -d /run/p0-media-test.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
request() {
    local method=$1 uri=$2 body=${3:-} token=${4:-} rc attempt
    # No secret in process arguments or on the serial console; use curl config from stdin.
    {
        printf 'url = "http://127.0.0.1:8096%s"\nrequest = "%s"\n' "$uri" "$method"
        if [[ $token != - ]]; then
            printf 'header = "Authorization: MediaBrowser Client=\\\"P0 private fixture\\\", Device=\\\"Offline appliance\\\", DeviceId=\\\"p0-fixture\\\", Version=\\\"1\\\"'
            [[ -z $token ]] || printf ', Token=\\\"%s\\\"' "$token"
            printf '"\n'
        fi
        if [[ -n $body ]]; then
            printf 'header = "Content-Type: application/json"\ndata-binary = "%s"\n' "${body//\"/\\\"}"
        fi
    } > "$work/request"
    for attempt in {1..4}; do
        if timeout 10 podman exec -i p0-slice-jellyfin /usr/bin/curl --max-filesize 524288 --max-time 8 \
            --silent --write-out '%{http_code}' --config - < "$work/request" > "$work/response"; then
            break
        else
            rc=$?
            # HTTP was not sent on a refused TCP connect. Never replay a mutating HTTP response.
            if [[ $rc != 7 || $attempt == 4 ]]; then printf 'media client failed %s %s: %s\n' "$method" "$uri" "$rc" >&2; return "$rc"; fi
            sleep 1
        fi
    done
    status=$(tail -c 3 "$work/response")
    [[ $status =~ ^[0-9]{3}$ ]]
    head -c -3 "$work/response" > "$work/body"
}
valid() { [[ $status =~ ^20[014]$ ]] || { printf 'media unexpected HTTP status %s\n' "$status" >&2; return 1; }; }
text() { reply=$(<"$work/body"); }
random_hex() { od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]'; }
login() {
    local name=$1 pass pattern
    pass=$(<"$actors/$name")
    [[ $pass =~ ^[0-9a-f]{64}$ ]]
    request POST /Users/AuthenticateByName '{"Username":"'"$name"'","Pw":"'"$pass"'"}'
    text
    pattern='"AccessToken"[[:space:]]*:[[:space:]]*"([A-Za-z0-9_-]{24,128})"'
    [[ $status == 200 && $reply =~ $pattern ]]
    auth=${BASH_REMATCH[1]}
    pattern='"Id"[[:space:]]*:[[:space:]]*"([a-f0-9]{32})"'
    [[ $reply =~ $pattern ]]
    who=${BASH_REMATCH[1]}
}
request GET /System/Info/Public
text
[[ $status == 200 ]]
if [[ $phase == origin ]]; then
    grep -q '<IsStartupWizardCompleted>false</IsStartupWizardCompleted>' "$state/config/system.xml"
    mkdir -m 0700 "$actors"
    random_hex > "$actors/p0admin"
    random_hex > "$actors/p0viewer"
    install -d -m 0700 -o 10000 -g 10000 "$state/media"
    timeout 15 podman exec p0-slice-jellyfin /usr/lib/jellyfin-ffmpeg/ffmpeg -loglevel error -nostdin \
        -f lavfi -i 'sine=frequency=439:sample_rate=44100:duration=3' -metadata title='P0 private fixture tone' \
        /p0/state/media/fixture.wav
    # The public health endpoint can respond while the native wizard is still starting.
    for _ in {1..12}; do
        request GET /Startup/Configuration
        [[ $status == 503 ]] || break
        sleep 1
    done
    valid
    request POST /Startup/Configuration '{"UICulture":"en-US","MetadataCountryCode":"US","PreferredMetadataLanguage":"en"}'
    valid
    request GET /Startup/User
    valid
    request POST /Startup/User '{"Name":"p0admin","Password":"'"$(<"$actors/p0admin")"'"}'
    valid
    request POST /Startup/RemoteAccess '{"EnableRemoteAccess":false,"EnableAutomaticPortMapping":false}'
    valid
    request POST /Startup/Complete '{}'
    valid
    login p0admin
    request POST '/Library/VirtualFolders?name=P0Fixture&collectionType=music&refreshLibrary=true' \
        '{"LibraryOptions":{"PathInfos":[{"Path":"/p0/state/media"}],"EnableRealtimeMonitor":false,"EnableInternetProviders":false,"TypeOptions":[{"Type":"Audio","MetadataFetchers":[],"ImageFetchers":[]}]}}' "$auth"
    valid
    request POST /Users/New '{"Name":"p0viewer","Password":"'"$(<"$actors/p0viewer")"'"}' "$auth"
    valid
else
    grep -q '<IsStartupWizardCompleted>true</IsStartupWizardCompleted>' "$state/config/system.xml"
fi
login p0viewer
request GET /Users/Me '' "$auth"
text
[[ $status == 200 && $reply == *'"IsAdministrator":false'* ]]
pattern='"Id"[[:space:]]*:[[:space:]]*"([a-f0-9]{32})"'
item=
for _ in {1..12}; do
    request GET "/Users/$who/Items?Recursive=true&IncludeItemTypes=Audio" '' "$auth"
    text
    if [[ $status == 200 && $reply == *'P0 private fixture tone'* && $reply =~ $pattern ]]; then item=${BASH_REMATCH[1]}; break; fi
    [[ $phase == origin ]]
    sleep 1
done
[[ -n $item ]]
request GET "/Audio/$item/stream?static=true" '' "$auth"
[[ $status == 200 && $(head -c 4 "$work/body") == RIFF ]]
audio=$(sha256sum "$work/body" | cut -d ' ' -f1)
[[ $audio == "$(sha256sum "$state/media/fixture.wav" | cut -d ' ' -f1)" ]]
printf 'P0-JELLYFIN-PLAYBACK non-admin streamed fixture SHA-256 %s\n' "$audio"
request GET "/Audio/$item/stream?static=true" '' -
if [[ ! $status =~ ^(401|403|404)$ ]]; then
    printf 'anonymous audio did not pass required denial: HTTP %s\n' "$status" >&2
    false
fi
if [[ $phase == origin ]]; then
    request POST "/Users/$who/FavoriteItems/$item" '{}' "$auth"
    valid
fi
request GET "/Users/$who/Items/$item" '' "$auth"
text
[[ $status == 200 && $reply == *'"IsFavorite":true'* ]]
printf 'P0-JELLYFIN %s %s %s %s %s\n' "$phase" "$(<"$site/site-id")" "$(<"$site/active")" "$item" "$audio"

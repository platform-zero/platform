#!/bin/bash
# Sourced ONLY by the v2 transient observer (not a product initializer). No entry
# command, credential, URI, arbitrary matcher or receipt import. Native fixture
# custody runs as the selected daemon uid and is separate from the two human actors.
alerts_native_config() {
    local ctr=p0v3-vm-alertmanager
    [[ $(timeout 5 podman --remote=false inspect --type container --format '{{range .Mounts}}{{if eq .Destination "/alertmanager"}}{{.Source}}{{end}}{{end}}' "$ctr") == "$site/volumes/alertmanager" ]]
    [[ $(timeout 5 podman --remote=false exec --user 65534 "$ctr" /bin/busybox sha256sum /etc/alertmanager/alertmanager.yml | cut -c1-64) == 567fd4bd72a73c51d611e907bd05a76e9360ae1689c40b00e667f588f0fdfa4b ]]
}
alerts_native_add() {
    timeout 15 podman --remote=false exec --user 65534 p0v3-vm-alertmanager /bin/amtool --alertmanager.url=http://127.0.0.1:9093 silence add \
        --duration=8760h --author=p0v3-qualification --comment="Original private synthetic-only qualification $1" "case=$1"
}
alerts_native_get() {
    timeout 10 podman --remote=false exec --user 65534 p0v3-vm-alertmanager /bin/busybox wget -q -O - "http://127.0.0.1:9093/api/v2/silence/$1"
}
alerts_native_original() (
    set -euo pipefail; umask 077
    local phase=$1 casepin=$2 sid=$3 policy=$4 subject=$5 leaf=$6 root=$site/alertmanager-qualification
    [[ $phase == first-use || $phase == reboot || $phase == restore ]]
    local hex='^[a-f0-9]{64}$' uuid='^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
    [[ $casepin =~ $hex && $policy =~ $hex && $leaf =~ $hex && $sid =~ $uuid && $subject =~ $uuid ]]
    local context key id original
    context=$(printf 'p0-alertmanager-native-silence-v1\n%s\n' "$casepin"; printf '%s\n' "$sid" "$policy" "$subject" "$leaf")
    key=$(printf '%s\n' "$context" | sha256sum | cut -c1-16)
    alerts_native_config
    if [[ $phase == first-use ]]; then
        # Exclusive directory BEFORE the only write. A lost ACK leaves an uncertain
        # intent, not permission to call amtool again. This creates ONLY a silence.
        mkdir -m 700 -- "$root"; printf '%s\n' "$context" > "$root/create.intent"; sync -f "$root"
        id=$(alerts_native_add "$key"); [[ $id =~ $uuid ]]
        printf '%s\n' "$id" > "$root/id"
        alerts_native_get "$id" | head -c 4097 > "$root/row"
        [[ -s $root/row && $(stat -c %s "$root/row") -le 4096 ]]
        (cd "$root" && sha256sum create.intent id row > completed); chmod 400 "$root"/{create.intent,id,row,completed}; sync -f "$root"
    fi
    [[ $(realpath -e "$root") == "$root" && $(stat -c '%u:%a' "$root") == "$(id -u):700" ]]
    for name in create.intent id row completed; do
        [[ -f $root/$name && ! -L $root/$name && $(stat -c '%u:%a:%h' "$root/$name") == "$(id -u):400:1" ]]
    done
    cmp -s "$root/create.intent" <(printf '%s\n' "$context")
    (cd "$root" && sha256sum create.intent id row | cmp -s completed -)
    id=$(<"$root/id"); [[ $id =~ $uuid && $(stat -c %s "$root/row") -le 4096 ]]
    original=$(sha256sum < "$root/completed" | cut -c1-64)
    printf '%s\n' "$original" "$casepin" "$id"; base64 -w0 < "$root/row"; printf '\n'
)

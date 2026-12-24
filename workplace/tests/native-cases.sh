#!/bin/bash
# Public fixture helper. The controller can acknowledge but cannot name, add,
# or retry a suite. Only the original sibling-VM diagnostic accepts a skip.
set -euo pipefail
observer=$1
local_site=no
if [[ ${P0_CA_TRANSPORT:-} == local ]]; then
    local_site=yes
    [[ -S /proc/self/fd/3 && -f /run/p0-ca-fresh/claimed &&
       ( $P0_CA_GROUP == workplace.private || $P0_CA_GROUP == workplace.integrated ) &&
       $(<"$CREDENTIALS_DIRECTORY/p0-ca-disruptive") == "$P0_CA_GROUP" ]]
    echo FULL-READY >&3
    IFS= read -r -t 900 start <&3
    [[ $start == start ]]
    if [[ $P0_CA_GROUP == workplace.integrated ]]; then
        echo 'FULL-CASE 0' >&3
        IFS= read -r -t 900 decision <&3
        [[ $decision == run ]]
        P0_CA_CASE=searxng /bin/bash "$observer" searxng workplace-case </dev/null >/dev/null 2>&1
        echo 'FULL-END 0 ok' >&3
    fi
else
    [[ -c /dev/virtio-ports/net.p0.workplace-cases && -f $CREDENTIALS_DIRECTORY/p0-workplace-peer ]]
fi
index=0
failed=no
for task in planka-sso forgejo-sso element-sso wikijs seafile-sso localmail-direct donetick-direct grafana-direct jupyterhub-sso firefly-direct homeassistant-sso jellyfin-sso mastodon-sso; do
    ((++index)); echo "FULL-CASE $index" >&3
    IFS= read -r -t 900 decision <&3
    case $decision in skip) [[ $local_site == no ]]; continue;; run) :;; *) exit 1;; esac
    if P0_CA_CASE=$task /bin/bash "$observer" "$task" workplace-case </dev/null >/dev/null 2>&1; then
        outcome=ok
    else
        outcome=failed
        failed=yes
    fi
    echo "FULL-END $index $outcome" >&3
done
if [[ $local_site == yes ]]; then
    [[ $failed == no ]]
    echo FULL-WORKPLACE-END >&3
    IFS= read -r -t 900 finished <&3
    [[ $finished == 'done' ]]
    echo FULL-COMPLETE >&3
fi

#!/bin/bash
# Run the ordinary navigation control on loopback only; no media, fixture site, or key store.
set -euo pipefail
umask 077
ulimit -c 0
[[ ( $# == 3 || $# == 4 ) && $EUID != 0 ]]
case ${4:-document} in
    document|form-redirect) script=element-document-provenance.cjs ;;
    subresource) script=element-subresource-provenance.cjs ;;
    preflight|preflight-deny) script=element-preflight-observation.cjs ;;
    entry-tls|entry-deny|entry-redirect|entry-untrusted|entry-handoff|entry-handoff-stale) script=element-initial-navigation.cjs ;;
    native-upgrade) script=browser-native-upgrade-observation.cjs ;;
    seafile-session-cookie) script=seafile-session-cookie-control.cjs ;;
    forgejo-native-form) script=forgejo-native-form-control.cjs ;;
    sogo-original-login) script=sogo-original-login-control.cjs ;;
    alertmanager-visible-detail) script=alertmanager-visible-detail-control.cjs ;;
    ntfy-poll-fetch) script=ntfy-poll-fetch-observation.cjs ;;
    ntfy-reader-allow|ntfy-reader-deny) script=ntfy-reader-context-control.cjs ;;
    *) exit 2 ;;
esac
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
[[ $1 == /* && $2 == /* && $3 == /* ]]
[[ $(sha256sum < "$2") == '8f75d56e13d6c6f0c745349e11b1a93939c1a7049d6a7ec858f9a5b674af2764  -' ]]
[[ $(sha256sum < "$3/../playwright-core/lib/server/chromium/crNetworkManager.js") == 'ad55830a87387450440a4b372ae6a93a6c91c089ccc1e72ffeb298662dddb744  -' ]]
work=$(mktemp -d -- "$1/element-http-provenance.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -m0700 "$work/tmp" "$work/run"
timeout -k 5s 40s unshare -Urnmpf --mount-proc --kill-child --propagation private /bin/bash -eu -c '
    ip link set lo up
    [[ $(ip -o link show | wc -l) == 1 && -z $(ip route show) ]]
    if [[ $6 == seafile-session-cookie || $6 == forgejo-native-form || $6 == sogo-original-login || $6 == alertmanager-visible-detail || $6 == ntfy-reader-allow || $6 == ntfy-reader-deny ]]; then
        printf "443\n" > /proc/sys/net/ipv4/ip_unprivileged_port_start
    fi
    mount --bind "$1/tmp" /tmp
    mount --bind "$1/run" /run
    exec unshare -U --map-user=1000 --map-group=1000 setpriv --no-new-privs -- \
        env -i PATH=/usr/bin:/bin LANG=C.UTF-8 HOME=/tmp TMPDIR=/tmp node "$2/$5" "$4" "$3" "$6"
' -- "$work" "$here" "$2" "$3" "$script" "${4:-document}"

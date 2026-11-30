#!/bin/bash
# Local browser controls only. No interface but loopback and no guest, public
# HTTPS service, host sockets, or login credentials. Pass pinned local tools.
set -euo pipefail
umask 077
ulimit -c 0
[[ $# == 2 && $EUID != 0 ]]
module=$(realpath -e -- "$1"); browser=$(realpath -e -- "$2"); here=$(cd -- "$(dirname -- "$0")" && pwd -P)
[[ $(sha256sum < "$browser" | cut -c1-64) == 8f75d56e13d6c6f0c745349e11b1a93939c1a7049d6a7ec858f9a5b674af2764 ]]
unshare -Urnmpf --mount-proc --kill-child --propagation private /bin/bash -eu -c '
    ip link set lo up; [[ $(ip -o link | wc -l) == 1 && -z $(ip route show) ]]
    printf "443\n" > /proc/sys/net/ipv4/ip_unprivileged_port_start
    mount -t tmpfs -o mode=1777,nosuid,nodev,size=512m tmpfs /tmp
    mount -t tmpfs -o mode=755,nosuid,nodev,size=1m tmpfs /run
    exec unshare -U --map-user=1000 --map-group=1000 setpriv --no-new-privs -- \
      env -i PATH=/usr/bin:/bin HOME=/tmp TMPDIR=/tmp LANG=C.UTF-8 PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
      bash -eu -c '\''
        cd /tmp; umask 077
        openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 1 -subj /CN=synthetic-wiki-test -addext basicConstraints=critical,CA:TRUE 2>/dev/null
        openssl req -new -newkey rsa:2048 -nodes -keyout tls.key -out leaf.csr -subj /CN=wiki.p0.home.arpa 2>/dev/null
        printf "%s\n" subjectAltName=DNS:wiki.p0.home.arpa,DNS:auth.p0.home.arpa extendedKeyUsage=serverAuth basicConstraints=CA:FALSE > leaf.ext
        openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -extfile leaf.ext -days 1 -out tls.pem 2>/dev/null
        rm ca.key
        for db in /tmp/.pki/nssdb /tmp/.local/share/pki/nssdb; do
          mkdir -p "$db"; certutil -N --empty-password -d "sql:$db"; certutil -A -d "sql:$db" -n synthetic -t C,, -i ca.pem
        done
        exec node "$1/test-wikijs-content.cjs" "$2" "$3"
      '\'' -- "$@"
' -- "$here" "$module" "$browser"

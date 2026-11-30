#!/bin/bash
# One offline synthetic component, never a site or VM. No external listener,
# network route, shared NSS profile, credentials, screenshots or traces.
set -eu
umask 077
ulimit -c 0
[[ $# == 2 && $EUID != 0 ]]
module=$(realpath -e -- "$1"); elf=$(realpath -e -- "$2"); tests=$(cd -- "$(dirname -- "$0")" && pwd -P)
[[ $(sha256sum < "$elf" | cut -d' ' -f1) == 8f75d56e13d6c6f0c745349e11b1a93939c1a7049d6a7ec858f9a5b674af2764 ]]
python3 -IB - "$tests/../../qualification/runners/appliance_keycloak_case.py" "$module" <<'PY'
from pathlib import Path
import runpy, sys
try:
    host = runpy.run_path(sys.argv[1])
    if host['playwright_tree'](Path(sys.argv[2])) != host['PW_TREE']:
        raise ValueError
except Exception:
    raise SystemExit('seafile-offline-client-refused') from None
PY
unshare -Urnmpf --mount-proc --kill-child --propagation private bash -eu -c '
  ip link set lo up; [[ $(ip -o link | wc -l) == 1 && -z $(ip route show) ]]
  echo 443 >/proc/sys/net/ipv4/ip_unprivileged_port_start
  mount -t tmpfs -o mode=1777,nosuid,nodev,size=384m tmpfs /tmp
  mount -t tmpfs -o mode=755,nosuid,nodev,size=1m tmpfs /run
  exec unshare -U --map-user=1000 --map-group=1000 setpriv --no-new-privs -- env -i PATH=/usr/bin:/bin HOME=/tmp TMPDIR=/tmp LANG=C.UTF-8 PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 bash -eu -c '\''
    cd /tmp; umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 1 -subj /CN=offline-control -addext basicConstraints=critical,CA:TRUE 2>/dev/null
    openssl req -new -newkey rsa:2048 -nodes -keyout tls.key -out csr -subj /CN=files.p0.home.arpa 2>/dev/null
    echo subjectAltName=DNS:files.p0.home.arpa,DNS:auth.p0.home.arpa,DNS:keycloak-auth.p0.home.arpa >ext
    openssl x509 -req -in csr -CA ca.pem -CAkey ca.key -CAcreateserial -extfile ext -days 1 -out tls.pem 2>/dev/null
    rm ca.key
    for db in /tmp/.pki/nssdb /tmp/.local/share/pki/nssdb; do
      mkdir -p "$db"; certutil -N --empty-password -d "sql:$db"; certutil -A -d "sql:$db" -n offline -t C,, -i ca.pem
    done
    exec node "$1/test-seafile-browser-control.cjs" "$2" "$3"
  '\'' -- "$@"
' -- "$tests" "$module" "$elf"

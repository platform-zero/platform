#!/usr/bin/env bash
# Exercise the parent-directory boundary, not package acquisition or a real base.
set -euo pipefail
umask 077
[[ $EUID != 0 ]]
here=$(cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -m 2700 "$work/output"
chmod g+s "$work/output"
printf '%s\n' '#!/bin/bash' 'set -eu' > "$work/mmdebstrap"
# A controlled stand-in verifies the output parent is already independent of
# the setgid scratch directory when the first apt directories are created.
tee -a "$work/mmdebstrap" >/dev/null <<'SH'
while [[ $1 != trixie ]]; do shift; done
root=$2
[[ $(stat -c '%u:%g:%a' "$(dirname -- "$root")") == 0:0:700 ]]
mkdir -p "$root"/{etc/apt/{preferences.d,sources.list.d},var/{lib/{apt,dpkg/triggers},cache/apt}}
if [[ ${BAD_METADATA:-} ]]; then chmod g+s "$root/var/lib/dpkg/triggers"; fi
SH
chmod 0700 "$work/mmdebstrap"
run() {
    PATH="$work:/usr/bin:/bin" setpriv --no-new-privs unshare --user --map-root-user --net -- \
        setpriv --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all \
        bash "$here/../build-debian13-base.sh" 20261001T000000Z 20261001T000000Z "$work/output/$1"
}
run good.tar >/dev/null
[[ -s $work/output/good.tar ]]
if BAD_METADATA=yes run wrong.tar >"$work/log" 2>&1; then exit 1; fi
grep -Fxq 'unexpected base package metadata: var/lib/dpkg/triggers' "$work/log"
[[ ! -e $work/output/wrong.tar ]]

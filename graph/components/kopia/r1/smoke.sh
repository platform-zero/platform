#!/bin/bash
# Canonical VM observer body (called from the product's offline OVMF diagnostics).
set -Eeuo pipefail
umask 077
site=/var/lib/p0
repo=$site/volumes/kopia-repository
task=/usr/libexec/p0/kopia-task
[[ -x $task && -f /usr/share/p0/tasks/kopia.json ]]
stage=$site/kopia-staging
[[ -z $(ls -A "$repo") && ! -f /etc/containers/systemd/p0v3-vm-kopia.container ]]
! systemctl is-active --quiet p0v3-vm-kopia.service
install -d -m 0700 "$stage"
install -d -m 0700 -o 10000 -g 10000 "$stage/export"
password=$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')
head -c 4096 /dev/urandom > "$stage/export/source"
chown 10000:10000 "$stage/export/source"
witness=$(sha256sum < "$stage/export/source")
run_task() { printf '%s\n' "$password" | "$task" "$@"; }
run_task init
if run_task init; then exit 1; fi
run_task snapshot export >/dev/null
run_task list > /run/p0-proof/snapshots.json
object=$(podman run --rm --interactive --network=none --pull=never --read-only --cap-drop=all \
    --security-opt=no-new-privileges --image-volume=ignore --entrypoint=/usr/local/bin/python3 "$1" -I -c \
    'import json,sys; [snapshot] = json.load(sys.stdin); assert snapshot["source"]["path"] == "/export"; print(snapshot["rootEntry"]["obj"])' < /run/p0-proof/snapshots.json)
# Only the repository crosses this boundary; config and cache were already ephemeral.
mv "$repo" "$site/volumes/kopia-original"
cp -a "$site/volumes/kopia-original" "$repo"
rm -r -- "$stage/export"
repohash() { find "$repo" -type f -exec sha256sum {} + | LC_ALL=C sort | sha256sum; }
before=$(repohash)
if printf 'wrong-%s\n' "$password" | "$task" list > /run/p0-proof/wrong 2>&1; then exit 1; fi
grep -q 'native repository connection refused' /run/p0-proof/wrong
run_task verify >/dev/null
run_task restore "$object" recovered >/dev/null
[[ $(sha256sum < "$stage/recovered/recovered/source") == "$witness" && $(repohash) == "$before" ]]
[[ -z $(podman ps --filter ancestor=3033ab0726ec64ff091d7f584f52987390e59eb7d30ca16bd36fcdc34c58ad96 --format '{{.ID}}') ]]
printf 'PASS: native Kopia manual init/snapshot/repository-only restore, wrong password denied, read-only repository unchanged\n'

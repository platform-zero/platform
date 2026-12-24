#!/bin/bash
# Transient manual-task witness. No host command/credential input except the fixed read-only key disk.
set -Eeuo pipefail
umask 077
export LC_ALL=C
exec </dev/null >/dev/null 2>&1
ulimit -c 0
site=/var/lib/p0
repo=$site/volumes/kopia-repository
stage=$site/kopia-staging
task=/usr/libexec/p0/kopia-task
phase=${1:-}; original=${2:-}
work=$(mktemp -d /run/p0-kopia-check.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
step=admission
[[ -c /dev/ttyS1 && ! -L /dev/ttyS1 ]]
stty -F /dev/ttyS1 115200 raw -echo clocal -crtscts
trap 'printf "P0-KOPIA stop %s %s\n" "$phase" "$step" > /dev/ttyS1' ERR
[[ $EUID == 0 && ${P0_OBSERVER_UART:-} == 1 && ( $phase == install || $phase == reboot || $phase == restore ) ]]
[[ $phase == install && $original == new || $phase != install && $original =~ ^[0-9a-f]{64}$ ]]
mountpoint -q "$site"
[[ $(lsblk -ndo RO "$(findfs LABEL=P0ROOT)") == 0 ]]
findmnt -rn -M / -t ext4 -O rw >/dev/null
for nic in /sys/class/net/*; do [[ ! -e $nic/device ]]; done
[[ -x $task && -f /usr/share/p0/tasks/kopia.json && ! -s /usr/share/p0/services.list && ! -s /usr/share/p0/initializers.tsv && ! -s /usr/share/p0/site-policy.list ]]
[[ ! -e $site/commission.policy && ! -e /etc/containers/systemd/p0v3-vm-kopia.container ]]
if systemctl is-active --quiet p0v3-vm-kopia.service; then false; fi
keydev=/dev/disk/by-id/virtio-p0-kopia-custody
[[ -b $keydev && $(blockdev --getro "$keydev") == 1 && $(blockdev --getsize64 "$keydev") == 512 ]]
IFS= read -r password < "$keydev"; [[ $password =~ ^[0-9a-f]{64}$ ]]
run_task() { printf '%s\n' "$password" | "$task" "$@"; }
repohash() {
    # Include relative names, owners and modes, not atimes or the mount path.
    (cd "$repo"; [[ -z $(find . ! -type d ! -type f -print -quit) ]]
        find . -printf '%m %U %G %p\n' | sort
        find . -type f -print0 | sort -z | xargs -0 -r sha256sum) | sha256sum | cut -d ' ' -f1
}
body='P0 manual recovery qualification: original quiesced export.'
witness=$(printf '%s\n' "$body" | sha256sum | cut -d ' ' -f1)
check=$site/kopia-manual-qualification
if [[ $phase == install ]]; then
    step=manual-boundary
    [[ -z $(find "$repo" -mindepth 1 -print -quit) && -z $(find "$stage" -mindepth 1 -print -quit) && ! -e $check ]]
    mkdir -m 0700 "$check"
    printf '%s\n' init > "$check/init.intent"; sync -f "$check"
    step=init
    run_task init
    if run_task init > "$work/duplicate" 2>&1; then false; fi
    grep -Fxq 'kopia-task: repository is not empty' "$work/duplicate"
    install -d -m 0700 -o 10000 -g 10000 "$stage/export"
    printf '%s\n' "$body" > "$stage/export/source"; chown 10000:10000 "$stage/export/source"
    printf '%s\n' "$witness" > "$check/snapshot.intent"; sync -f "$check"
    step=snapshot
    run_task snapshot export > "$work/ack"
else
    step='original-intents'
    [[ ! -e $stage/export && ! -L $stage/export && ! -L $check && $(<"$check/init.intent") == init && $(<"$check/snapshot.intent") == "$witness" ]]
fi
step=list
before=$(repohash)
run_task list > "$work/list"
[[ $(stat -c %s "$work/list") -le 65536 ]]
# Canonical task emits native JSON. Fixed exact singleton path+object only; no output of raw body.
[[ $(grep -Ec '"path"[[:space:]]*:[[:space:]]*"/export"' "$work/list") == 1 ]]
object=$(grep -oE '"obj"[[:space:]]*:[[:space:]]*"[a-z0-9]{20,100}"' "$work/list" | cut -d '"' -f4)
[[ $object =~ ^[a-z0-9]{20,100}$ ]]
repin=$(printf '%s\n' "$object" "$witness" "$before" | sha256sum | cut -d ' ' -f1)
step=verify
if printf 'wrong-%s\n' "$password" | "$task" list > "$work/wrong" 2>&1; then false; fi
grep -Fxq 'kopia-task: native repository connection refused' "$work/wrong"
run_task verify > "$work/verify"
[[ $(repohash) == "$before" ]]
if [[ $phase == install ]]; then
    step=remove-export
    rm -- "$stage/export/source"; rmdir -- "$stage/export"
    printf '%s\n' "$repin" > "$check/original"; sync -f "$check"
else
    [[ $repin == "$original" && $(<"$check/original") == "$original" ]]
fi
if [[ $phase == restore ]]; then
    step=restore
    printf '%s\n' "$repin" > "$check/restore.intent"; sync -f "$check"
    run_task restore "$object" proven > "$work/restore"
    [[ -f $stage/proven/recovered/source && ! -L $stage/proven/recovered/source && $(sha256sum < "$stage/proven/recovered/source" | cut -d ' ' -f1) == "$witness" ]]
    [[ $(find "$stage/proven/recovered" -type f | wc -l) == 1 && $(repohash) == "$before" ]]
fi
step=cleanup
[[ -z $(podman --remote=false ps --all --filter ancestor=3033ab0726ec64ff091d7f584f52987390e59eb7d30ca16bd36fcdc34c58ad96 --format '{{.ID}}') ]]
printf 'P0-KOPIA done %s %s\n' "$phase" "$repin" > /dev/ttyS1

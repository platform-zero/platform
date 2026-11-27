#!/bin/bash
# Exercise the admitted guest task, never invoke Podman directly.
set -Eeuo pipefail
umask 077
trap 'printf "P0-WAVE diagnostic failed line=%s status=%s\n" "$LINENO" "$?" >&2' ERR
phase=$1
site=/var/lib/p0
runtime=/opt/p0/bin/p0-runtime
active=$(<"$site/active")
[[ $active =~ ^[a-f0-9]{64}$ && -f /run/p0-slice/kopia.task ]]
if systemctl is-active --quiet p0-slice-kopia.service; then exit 1; fi
if [[ $phase == origin ]]; then
    [[ -z $(ls -A "$site/state/kopia/repository") ]]
    scratch=$(mktemp -d "$site/.boundary.XXXXXXXX")
    trap 'rm -rf -- "$scratch"' EXIT
    mkdir "$scratch/forged" "$scratch/older"
    install -m 600 "$site/bundles/$active/bundle.json" "$scratch/forged/bundle.json"
    # A zero signature has the correct length, but must not pass the trust gate.
    head -c 64 /dev/zero > "$scratch/forged/bundle.sig"
    if "$runtime" update "$scratch/forged" > "$scratch/rejected" 2>&1; then exit 1; fi
    grep -qi 'signature' "$scratch/rejected"
    install -m 600 "$site/proof-older.json" "$scratch/older/bundle.json"
    install -m 600 "$site/proof-older.sig" "$scratch/older/bundle.sig"
    for file in "$site/bundles/$active/"*.oci; do
        name=${file##*/}
        case $name in openbao.oci|kopia.oci) continue ;; esac
        ln -- "$file" "$scratch/older/$name"
    done
    if "$runtime" update "$scratch/older" > "$scratch/rejected" 2>&1; then exit 1; fi
    grep -q 'update sequence must increase' "$scratch/rejected"
    [[ $(<"$site/active") == "$active" ]]
    printf 'P0-SIGNING rejected unsigned update and signed sequence rollback\n'
fi
modprobe virtio_console
port=/dev/virtio-ports/p0.test.custody
for _ in {1..10}; do [[ -c $port ]] && break; sleep 1; done
[[ -c $port ]]
printf 'P0-KOPIA-TASK ready\n'
exec 8<>"$port"
connected=false
for _ in {1..10}; do
    if printf 'P0-KOPIA-TASK-WIRE\n' >&8 2>/dev/null; then connected=true; break; fi
    sleep 1
done
[[ $connected == true ]]
IFS= read -r -t 20 -u 8 password
[[ $password =~ ^[a-f0-9]{64}$ ]]
if [[ $phase == origin ]]; then
    printf '%s\n' "$password" | "$runtime" kopia init
    if printf '%s\n' "$password" | "$runtime" kopia init >/dev/null 2>&1; then exit 1; fi
    fixture=$(od -An -v -N96 -tx1 /dev/urandom | tr -d '[:space:]')
    witness=$(printf '%s' "$fixture" | sha256sum | cut -d ' ' -f 1)
    object=$(printf '%s\n%s' "$password" "$fixture" | "$runtime" kopia snapshot)
    [[ $object =~ ^[a-z0-9]{20,100}$ ]]
    printf '%s\n%s\n' "$object" "$witness" >&8
else
    [[ $phase == restore ]]
    IFS= read -r -t 20 -u 8 object
    [[ $object =~ ^[a-z0-9]{20,100}$ ]]
    case ${password:0:1} in a) wrong=b${password:1} ;; *) wrong=a${password:1} ;; esac
    dir=$(mktemp -d /run/p0-kopia-negative.XXXXXXXX)
    trap 'rm -rf -- "$dir"' EXIT
    if printf '%s\n' "$wrong" | "$runtime" kopia restore "$object" > "$dir/out" 2> "$dir/err"; then exit 1; fi
    [[ ! -s $dir/out ]]
    grep -q 'Kopia native operation refused or failed' "$dir/err"
    witness=$(printf '%s\n' "$password" | "$runtime" kopia restore "$object" | sha256sum | cut -d ' ' -f 1)
    printf '%s\n' "$witness" >&8
fi
IFS= read -r -t 20 -u 8 ack
[[ $ack == DONE ]]
printf 'DONE\n' >&8

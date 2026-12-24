#!/bin/bash
# Exercise the real CLI and failure exits WITHOUT using the host's /run or Podman.
set -euo pipefail
umask 077
[[ $EUID != 0 ]] || { echo 'Run unprivileged with user namespaces enabled' >&2; exit 2; }
cd "$(dirname "$0")/../guest"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
# Trace the build-time projection too, including the entry point used by assembly.
# Use the actual .cover records rather than a rounded summary percentage.
python3 -IB -m trace --count --missing --coverdir="$tmp/python" --ignore-dir=/usr/lib \
    --module unittest discover -s ../../qualification/journey_core -p test_assurance.py
awk '/^>>>>>>/ {print "uncovered: " $0; missing=1} /^[[:space:]]*[1-9][0-9]*:/ {seen++}
    END {print "assurance.py lines exercised:", seen; exit (!seen || missing)}' "$tmp/python/assurance.cover"
mkdir -p "$tmp/unit" "$tmp/root/"{run,cov}
export CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local
go=${CHECK_GO:-go}
"$go" test -cover -covermode=set assurance.go assurance_test.go -args -test.gocoverdir="$tmp/unit"
"$go" build -cover -covermode=set -o "$tmp/root/ca" assurance.go
# Missing deployment: publish unknown, never an empty success. Then simulate
# an undeliverable stdout and an exhausted reporting filesystem independently.
GOCOVERDIR=/cov unshare -Urnm -- bash -eu -c '
    cd "$1"
    result=0; /usr/sbin/chroot . /ca >out || result=$?
    [[ $result == 1 ]]
    grep -Fq "\"inventory\":\"unknown\"" run/p0-ca.json
    result=0; /usr/sbin/chroot . /ca >/dev/full || result=$?
    [[ $result == 2 ]]
    mount -t tmpfs -o size=4096 tmpfs run
    dd if=/dev/zero of=run/full bs=4096 count=1 status=none
    result=0; /usr/sbin/chroot . /ca >out || result=$?
    [[ $result == 2 && ! -s out && ! -e run/p0-ca.json ]]
    if compgen -G "run/.ca-*" >/dev/null; then exit 1; fi
' -- "$tmp/root"
"$go" tool covdata textfmt -i="$tmp/unit,$tmp/root/cov" -o="$tmp/profile"
"$go" tool cover -func="$tmp/profile"
awk 'NR>1 && $NF==0 {print "uncovered: " $1; missing=1} END {exit (NR<2 || missing)}' "$tmp/profile"

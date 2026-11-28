#!/bin/bash
# Private mount/user namespace; never opens an actual site or writes host /var/lib or /root.
set -euo pipefail
here=$(realpath "$(dirname "$0")/../guest")
if [[ ${1:-} != in-namespace ]]; then exec unshare -Ur -m --propagation private -- "$0" in-namespace; fi
[[ $EUID == 0 && $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
umask 077
mount -t tmpfs -o mode=0755 tmpfs /var/lib
mkdir /var/lib/p0; mount -t tmpfs -o mode=0700 tmpfs /var/lib/p0
mount -t tmpfs -o mode=0755 tmpfs /usr/libexec
mount -t tmpfs -o mode=0700 tmpfs /root
mkdir /usr/libexec/p0 /var/lib/p0/inputs
install -m 0755 "$here/site-commission.sh" /usr/libexec/p0/site-commission
site=/var/lib/p0
printf '%s\n' owner-login > /root/plan
printf '%s\n' P0-COMMISSION-V1 owner-login=labowner owner-email=labowner@p0.invalid qbittorrent=not-accepted 'Local test notice' | /usr/libexec/p0/site-commission enroll "$site" /root/plan
mkdir -p "$site/site-render/slots"
printf '%s\n' original > "$site/site-render/complete"; chmod 0400 "$site/site-render/complete"
openssl rand 32 > "$site/site-render/slots/keycloak-owner-password"; chmod 0400 "$site/site-render/slots/keycloak-owner-password"
handoff() { "$here/owner-access.sh" "$@" >/root/stdout 2>/root/stderr; }
handoff keycloak /root/owner
[[ ! -s /root/stdout && $(stat -c '%a:%h' /root/owner) == 400:1 ]]
{ printf 'login=labowner\ninitial-password='; od -An -tx1 -v "$site/site-render/slots/keycloak-owner-password" | tr -d '[:space:]'; printf '\n'; } | cmp - /root/owner
if handoff keycloak /root/owner || handoff postgres-admin /root/admin; then exit 1; fi
ln -s /root/new /root/dangling; if handoff keycloak /root/dangling; then exit 1; fi
[[ ! -e /root/new && ! -e /root/admin && ! -s /root/stdout ]]
echo 'PASS: local owner handoff, no plaintext stdout or arbitrary master grant, protected no-replace output.'

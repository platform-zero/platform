#!/bin/bash
set -Eeuo pipefail
umask 077
if [[ ${P0_CA_TRANSPORT:-} == local ]]; then
    [[ -S /proc/self/fd/3 && -f /run/p0-ca-fresh/claimed && $1 =~ ^qbt-(direct|sso)$ ]]
else
    exec 3>/dev/ttyS1
    stty -F /dev/ttyS1 raw -echo
fi
trap 'echo "FAILED line $LINENO" >&3' ERR
while ! systemctl is-active -q p0-appliance.service; do
    fail=$(systemctl --failed --no-legend --plain | awk '/^p0/{print $1;exit}')
    if [[ -n $fail ]]; then echo "FAILED $fail" >&3; exit 1; fi
    sleep 2
done
p=$(mktemp -d /run/p0-qbt-ui.XXXXXXXX); trap 'rm -rf "$p"' EXIT
if [[ $1 == qbt-direct ]]; then
    grep -Fq '"v3/qbittorrent/r1":"native"' /usr/share/p0/auth-plan.json
    [[ ! -e /etc/containers/systemd/p0v3-vm-keycloak.container && ! -e /etc/containers/systemd/p0v3-vm-auth-gateway.container ]]
    [[ $(/usr/libexec/p0/site-commission value /var/lib/p0 owner-mail) == off ]]
    /usr/libexec/p0/owner-access qbittorrent "$p/owner-native"
    cp /var/lib/p0/volumes/caddy-data/caddy/pki/authorities/local/root.crt "$p/edge-ca.pem"
    python3 -IB "$CREDENTIALS_DIRECTORY/p0-qbt-browser" "$p" >&3
    exit 0
fi
if [[ $1 == qbt-sso ]]; then
    grep -Fq '"v3/qbittorrent/r1":"application_sso"' /usr/share/p0/auth-plan.json
    systemctl is-active -q p0v3-vm-qbittorrent-session.service
    for pair in owner-issuer:keycloak owner-mailbox:mail outsider-issuer:prometheus-excluded-issuer outsider-mailbox:prometheus-excluded-mailbox; do
        /usr/libexec/p0/owner-access "${pair#*:}" "$p/${pair%:*}"
    done
    cp /var/lib/p0/inputs/{identity,mail}-ca.pem "$p/"
    cp /var/lib/p0/volumes/caddy-data/caddy/pki/authorities/local/root.crt "$p/edge-ca.pem"
    python3 -IB "$CREDENTIALS_DIRECTORY/p0-qbt-browser" "$p" sso >&3
    exit 0
fi
[[ $1 == qbt ]]
for pair in issuer:keycloak mailbox:mail native:qbittorrent; do
    /usr/libexec/p0/owner-access "${pair#*:}" "$p/owner-${pair%:*}"
done
cp /var/lib/p0/inputs/{identity,mail}-ca.pem "$p/"
cp /var/lib/p0/volumes/caddy-data/caddy/pki/authorities/local/root.crt "$p/edge-ca.pem"
python3 -IB "$CREDENTIALS_DIRECTORY/p0-qbt-browser" "$p" >&3

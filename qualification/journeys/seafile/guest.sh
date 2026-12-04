#!/bin/bash
# Transient observer on a newly commissioned disposable VM only. No upstream listener or ACL is changed.
set -Eeuo pipefail
umask 077
exec 3>/dev/ttyS1
stty -F /dev/ttyS1 raw -echo
trap 'echo "FAILED line $LINENO" >&3' ERR
site=/var/lib/p0
until systemctl is-active --quiet p0-appliance.service; do
    failed=$(systemctl --failed --no-legend --plain --no-pager | awk '/^p0/{print $1}')
    if [[ -n $failed ]]; then printf 'FAILED %s\n' "${failed//$'\n'/ }" >&3; exit 1; fi
    sleep 2
done
case $1 in seafile|ntfy|element) suite=$1;; *) exit 1;; esac
[[ $(/usr/libexec/p0/site-commission value "$site" "$suite-roster") == enrolled ]]
# Only the MAC assigned by vm.py, on QEMU's restricted user network. No default route.
for addr in /sys/class/net/*/address; do
    if [[ $(<"$addr") == 52:54:00:70:00:01 ]]; then nic=${addr%/address}; nic=${nic##*/}; break; fi
done
busybox ip link set "${nic:?missing test NIC}" up
busybox ip addr add 10.0.2.15/24 dev "$nic"
proxy() {
    local address
    address=$(podman inspect --format "{{with index .NetworkSettings.Networks \"p0v3-vm-net-$1\"}}{{.IPAddress}}{{end}}" "p0v3-vm-$2")
    [[ $address =~ ^10\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
    systemd-run --quiet --unit="pw-$2" /usr/bin/systemd-socket-activate -l "10.0.2.15:$3" /usr/lib/systemd/systemd-socket-proxyd "$address:$3"
}
proxy identity-web caddy 443
proxy identity-mail mail 2993
dir=$(mktemp -d /run/p0-browser.XXXXXXXX)
trap 'rm -rf "$dir"' EXIT
if [[ $suite == ntfy ]]; then
    for role in subscriber visitor; do
        for kind in issuer token mailbox; do
            /usr/libexec/p0/owner-access "ntfy-$role-$kind" "$dir/$role-$kind"
        done
    done
    /usr/libexec/p0/ntfy-original install-publisher "$site" "$dir/publisher"
elif [[ $suite == element ]]; then
    for role in member-a member-b nonmember; do
        for kind in issuer mailbox; do
            /usr/libexec/p0/owner-access "element-$role-$kind" "$dir/$role-$kind"
        done
    done
else
for role in owner reader outsider; do
    for kind in issuer mailbox native; do
        service=seafile-$role-$kind
        if [[ $role == owner ]]; then case $kind in issuer) service=keycloak;; mailbox) service=mail;; native) service=seafile;; esac; fi
        /usr/libexec/p0/owner-access "$service" "$dir/$role-$kind"
    done
done
cp "$site/inputs/seafile-ca.pem" "$dir/"
fi
cp "$site"/inputs/{identity,mail}-ca.pem "$dir/"
cp "$site/volumes/caddy-data/caddy/pki/authorities/local/root.crt" "$dir/edge-ca.pem"
for file in "$dir"/*; do printf 'ITEM %s ' "${file##*/}" >&3; base64 -w0 "$file" >&3; echo >&3; done
echo READY >&3

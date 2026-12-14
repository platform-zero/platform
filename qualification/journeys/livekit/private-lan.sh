#!/bin/bash
# Root is used only to create one ephemeral netns/tap; run the driver and browsers as the caller.
# Invoke as: sudo --preserve-env=ANDROID_HOME unshare -n -- bash private-lan.sh IMAGE SCRATCH [--apk APK]
set -euo pipefail
[[ $EUID == 0 && ${SUDO_UID:?} != 0 && -n ${SUDO_GID:?} ]]
[[ $(ip -o link show | cut -d: -f2) == ' lo' ]]
ip link set lo up
ip tuntap add dev rtcpeer mode tap user "$SUDO_UID"
ip addr add 172.31.251.1/30 dev rtcpeer
ip link set rtcpeer up
# Only in this new, uplink-free network namespace. The AVD's DNS and TLS edge listeners
# bind loopback as the caller; the AVD and its drivers never run as root.
driver=$(dirname "$0")/run.py
if [[ ${1:-} == --full-stack-sso ]]; then
    shift
    driver=$(dirname "$0")/../../full_stack/run.py
    for option in "$@"; do
        if [[ $option == --ordinary-hairpin ]]; then
            # No public overrides. Only operator services have private addresses,
            # confined to this temporary mount namespace, never to the host.
            [[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
            [[ $(findmnt -n -o PROPAGATION -T /etc/hosts) == private ]]
            ! grep -Fqi 'datamancy.net' /etc/hosts || exit 1
            file=$(mktemp /dev/shm/p0-private-hosts.XXXXXXXX)
            trap 'rm -f -- "$file"' EXIT
            cp -- /etc/hosts "$file"
            printf '\n127.0.0.1 decisions.datamancy.net grafana.datamancy.net kopia.datamancy.net prometheus.datamancy.net qbittorrent.datamancy.net\n' >> "$file"
            chmod 644 "$file"
            mount --bind "$file" /etc/hosts
            rm -- "$file"
            trap - EXIT
            break
        fi
    done
    set -- --rtc "$@"
    sysctl -qw net.ipv4.ip_unprivileged_port_start=53
else
    for arg in "${@:3}"; do
        if [[ $arg == --apk ]]; then sysctl -qw net.ipv4.ip_unprivileged_port_start=53; break; fi
    done
fi
HOME=$(getent passwd "$SUDO_UID" | cut -d: -f6)
export PATH=/usr/local/bin:/usr/bin:/usr/sbin HOME
exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --init-groups -- "${RTC_DRIVER_PYTHON:-/usr/bin/python3}" -Bu "$driver" "$@"

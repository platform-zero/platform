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
    set -- --rtc "$@"
    sysctl -qw net.ipv4.ip_unprivileged_port_start=53
else
    for arg in "${@:3}"; do
        if [[ $arg == --apk ]]; then sysctl -qw net.ipv4.ip_unprivileged_port_start=53; break; fi
    done
fi
export PATH=/usr/local/bin:/usr/bin:/usr/sbin HOME="$(getent passwd "$SUDO_UID" | cut -d: -f6)"
exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --init-groups -- "${RTC_DRIVER_PYTHON:-/usr/bin/python3}" -Bu "$driver" "$@"

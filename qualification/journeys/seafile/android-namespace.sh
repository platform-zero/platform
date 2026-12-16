#!/bin/sh
# Invoked only under unshare -Urn. No uplink, DNS fallback, emulator snapshot or host ADB server.
set -eu
umask 077
[ "$(id -u)" = 0 ]
[ "$(ip -o link show | cut -d: -f2)" = ' lo' ]
ip link set lo up
case $3 in
  donetick-stock) [ "$#" = 4 ]; case $4 in ''|*[!a-z0-9.-]*) exit 1;; donetick-native.*.*) ;; *) exit 1;; esac
    names="--host-record=$4,10.0.2.2";;
  livekit) exit 1;; # requires the separate RTC isolate
  *) names=$(python3 "$1/../../journey_core/journey_routes.py" "$3");;
esac
crl=
if [ -n "${P0_ANDROID_CRL:-}" ]; then
    case $3 in
        element) ;;
        donetick-stock) [ "$4" = donetick-native.datamancy.net ] ;;
        *) exit 1 ;;
    esac
    [ -z "$(ip route show default)" ]
    revocation_host=$(python3 "$1/domain_crl.py" host "$P0_ANDROID_CRL")
    names="$names --host-record=$revocation_host,10.0.2.2"
    python3 "$1/domain_crl.py" serve "$P0_ANDROID_CRL" & crl=$!
fi
# shellcheck disable=SC2086 # names is a validated list of exact dnsmasq options
dnsmasq -d --conf-file=/dev/null --no-resolv --no-hosts --listen-address=127.0.0.1 --bind-interfaces \
    $names >/dev/null 2>&1 & dns=$!
python3 "$1/android_wire.py" device "$2" 443 & relay=$!
adb=$ANDROID_HOME/platform-tools/adb
trap 'kill "$dns" "$relay" ${crl:+"$crl"} 2>/dev/null || :; "$adb" kill-server 2>/dev/null || :' EXIT
"$adb" start-server
# Only now may the parent issue adb commands: a client can start its own daemon.
printf '%s\n' "$$" >"$HOME/ns.pid"
avd=${P0_AVD_NAME:-test}
case "$avd" in p0-????????) case ${avd#p0-} in *[!a-z0-9_]*) exit 1;; esac;; *) exit 1;; esac
"$ANDROID_HOME/emulator/emulator" -avd "$avd" -port 5554 -no-window -no-audio -no-boot-anim -no-snapshot \
    -no-metrics -gpu software -dns-server 127.0.0.1 -accel on

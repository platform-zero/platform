#!/bin/sh
# Invoked only under unshare -Urn. No uplink, DNS fallback, emulator snapshot or host ADB server.
set -eu
[ "$(id -u)" = 0 ]
[ "$(ip -o link show | cut -d: -f2)" = ' lo' ]
ip link set lo up
echo $$ > "$HOME/ns.pid"
case $3 in
  seafile) names='--address=/files.p0.home.arpa/10.0.2.2 --address=/files-native.p0.home.arpa/10.0.2.2';;
  ntfy) names='--address=/ntfy-native.p0.home.arpa/10.0.2.2';;
  element) names='--address=/matrix.p0.home.arpa/10.0.2.2 --address=/matrix-auth.p0.home.arpa/10.0.2.2 --address=/auth.p0.home.arpa/10.0.2.2';;
  *) exit 1;;
esac
dnsmasq -d --conf-file=/dev/null --no-resolv --no-hosts --listen-address=127.0.0.1 --bind-interfaces \
    $names >/dev/null 2>&1 & dns=$!
python3 "$1/android_wire.py" device "$2" 443 & relay=$!
adb=$ANDROID_HOME/platform-tools/adb
trap 'kill "$dns" "$relay" 2>/dev/null || :; "$adb" kill-server 2>/dev/null || :' EXIT
"$adb" start-server
"$ANDROID_HOME/emulator/emulator" -avd test -port 5554 -no-window -no-audio -no-boot-anim -no-snapshot \
    -no-metrics -gpu software -dns-server 127.0.0.1 -accel on

#!/bin/sh
# Already inside private-lan.sh's isolated namespace, running as its unprivileged owner.
set -eu
[ "$(id -u)" != 0 ]
[ "$(ip -o -4 addr show dev rtcpeer | awk '{print $4}')" = '172.31.251.1/30' ]
[ -z "$(ip route show default)" ]
[ -r "$RTC_CONTROL_CERTS/server.crt" ]
printf '%s\n' $$ >"$HOME/ns.pid"
dnsmasq -d --conf-file=/dev/null --no-resolv --no-hosts --listen-address=127.0.0.1 --bind-interfaces \
    --address=/matrix.p0.home.arpa/10.0.2.2 --address=/matrix-auth.p0.home.arpa/10.0.2.2 \
    --address=/auth.p0.home.arpa/10.0.2.2 --address=/matrix-rtc.p0.home.arpa/10.0.2.2 \
    --address=/chat.p0.home.arpa/10.0.2.2 & dns=$!
python3 "$1/android_wire.py" device "$2" 443 & edge=$!
adb=$ANDROID_HOME/platform-tools/adb
trap 'kill "$dns" "$edge" 2>/dev/null || :; "$adb" kill-server 2>/dev/null || :' EXIT
"$adb" start-server
"$ANDROID_HOME/emulator/emulator" -avd test -port 5554 -no-window -audio none \
    -grpc 8554 -grpc-tls-key "$RTC_CONTROL_CERTS/server.key" -grpc-tls-cer "$RTC_CONTROL_CERTS/server.crt" -grpc-tls-ca "$RTC_CONTROL_CERTS/ca.crt" \
    -camera-front "imagefile:$RTC_CAMERA" -camera-back "imagefile:$RTC_CAMERA" -no-snapshot -no-boot-anim \
    -no-metrics -gpu software -dns-server 127.0.0.1 -accel on

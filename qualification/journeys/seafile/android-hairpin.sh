#!/bin/sh
# The AVD uses its default networking and DNS, sharing the isolated LAN with Chromium.
set -eu
umask 077
[ "$(id -u)" != 0 ]
[ "$(ip -o -4 addr show dev rtcpeer | awk '{print $4}')" = '172.31.251.1/30' ]
[ -z "$(ip route show default)" ]
[ "$(ip -4 route get 125.253.33.105 | awk 'NR==1 {print $3,$5}')" = '192.168.0.1 p0hp0' ]
case $P0_AVD_NAME in test|p0-????????) ;; *) exit 1;; esac
if [ "$1" = livekit ]; then
    [ -r "$RTC_CONTROL_CERTS/server.crt" ]
    set -- -audio none -grpc 8554 -grpc-tls-key "$RTC_CONTROL_CERTS/server.key" \
        -grpc-tls-cer "$RTC_CONTROL_CERTS/server.crt" -grpc-tls-ca "$RTC_CONTROL_CERTS/ca.crt" \
        -camera-front "imagefile:$RTC_CAMERA" -camera-back "imagefile:$RTC_CAMERA"
else
    set -- -no-audio
fi
adb=$ANDROID_HOME/platform-tools/adb
trap '"$adb" kill-server 2>/dev/null || :' EXIT
"$adb" start-server
printf '%s\n' "$$" >"$HOME/ns.pid"
"$ANDROID_HOME/emulator/emulator" -avd "$P0_AVD_NAME" -port 5554 -no-window -no-boot-anim \
    -no-snapshot -no-metrics -gpu software -accel on "$@"

#!/usr/bin/env bash
# Genuine Android ntfy client action + isolated SQLite restore, against localhost sandbox ONLY.
# Never register as real datamancy.net acceptance or full-stack 2/2 evidence.
set -euo pipefail
[[ -n ${P0V3_ANDROID_ADB:-} && -n ${P0V3_ANDROID_SERIAL:-} ]] || exit 2
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
adb="$P0V3_ANDROID_ADB"
serial="$P0V3_ANDROID_SERIAL"
app=/mnt/media/p0-v3/cache/android-apks/binwiederhier_ntfy-android-v1.25.2-ntfy-1.25.2-fdroid-release.apk
sdk=/mnt/media/p0-v3/cache/android-sdk
printf '%s  %s\n' 8a1075c0963caa1e0dc404996531bc641cb2b982f92a4bc692d4999f9eb53f39 "$app" | sha256sum -c - >/dev/null
signature=$("$sdk/build-tools/36.0.0/apksigner" verify --print-certs "$app" | awk '/^Signer #1 certificate SHA-256 digest:/ {print $NF; exit}')
[[ "$signature" == 6e145d7ae685eff75468e5067e03a6c3645453343e4e181dac8b6b17ff67489d ]] || exit 1
curl --noproxy '*' --max-time 3 -fsS http://127.0.0.1:18486/v1/health | grep -q '"healthy":true'
run_platform() {
  (cd "$repo" && JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 \
    GRADLE_USER_HOME=/mnt/media/p0-v3/cache/gradle-user ./gradlew --offline :run --no-daemon --args="module ntfy $*")
}
dump_ui() {
  "$adb" -s "$serial" shell uiautomator dump /sdcard/p0v3.xml >/dev/null
  "$adb" -s "$serial" shell cat /sdcard/p0v3.xml | tr -d '\r'
}
tap() { "$adb" -s "$serial" shell input tap "$1" "$2"; }
subscribe() {
  local topic=$1 port=$2
  tap 943 2212; sleep 2
  local ui
  ui=$(dump_ui)
  [[ "$ui" == *'Subscribe to topic'* && "$ui" == *'Use another server'* ]] || { echo 'Subscription form absent' >&2; return 1; }
  tap 300 717; sleep 1
  tap 350 585
  "$adb" -s "$serial" shell input text "$topic"
  ui=$(dump_ui)
  if [[ "$ui" == *'Clear service URL'* ]]; then tap 942 940; fi
  tap 350 940
  "$adb" -s "$serial" shell input text "http://10.0.2.2:$port"
  tap 920 212; sleep 6
  ui=$(dump_ui)
  [[ "$ui" == *"10.0.2.2:$port/$topic"* ]] || { echo 'Android app did not subscribe to requested sandbox server' >&2; echo "$ui" >&2; return 1; }
}
"$adb" -s "$serial" install -r "$app" >/dev/null
"$adb" -s "$serial" shell monkey -p io.heckel.ntfy -c android.intent.category.LAUNCHER 1 >/dev/null
sleep 8
ui=$(dump_ui)
if [[ "$ui" == *permission_allow_button* ]]; then tap 540 1304; sleep 4; fi
ui=$(dump_ui)
[[ "$ui" == *'Subscribed topics'* && "$ui" == *'Add subscription'* ]] || { echo 'ntfy Android home not available' >&2; exit 1; }
topic="p0v3-android-$(date +%s)"
message="ntfy-android-action-$(date +%s)"
snapshot="android$(date +%s)"
restored=false
cleanup() {
  if [[ "$restored" == true ]]; then run_platform restore-remove "$snapshot" >/dev/null || true; fi
}
trap cleanup EXIT
subscribe "$topic" 18486
curl --noproxy '*' -fsS --max-time 5 -d "$message" "http://127.0.0.1:18486/$topic" >/dev/null
sleep 6
ui=$(dump_ui)
[[ "$ui" == *"$message"* ]] || { echo 'Android client did not display initial published notification' >&2; exit 1; }
echo 'Android ntfy subscribed to local sandbox and displayed a server-published message'
run_platform stop >/dev/null
run_platform snapshot "$snapshot" >/dev/null
run_platform restore "$snapshot" >/dev/null
restored=true
curl --noproxy '*' -fsS --max-time 5 "http://127.0.0.1:18487/$topic/json?poll=1" | grep -F "$message" >/dev/null || {
  echo 'Restored isolated server lost original message' >&2; exit 1;
}
tap 75 210; sleep 2
subscribe "$topic" 18487
restored_message="ntfy-restored-action-$(date +%s)"
curl --noproxy '*' -fsS --max-time 5 -d "$restored_message" "http://127.0.0.1:18487/$topic" >/dev/null
sleep 6
ui=$(dump_ui)
[[ "$ui" == *"$restored_message"* ]] || { echo 'Android client did not display message from restored server' >&2; exit 1; }
echo 'LOCAL SANDBOX COMPONENT ONLY: Android client displayed a new message from isolated restored ntfy; not a real-domain journey or release attempt.'

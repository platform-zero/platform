#!/usr/bin/env bash
# Isolated Android AVD lifecycle. --boot-check is diagnostic, not service acceptance.
set -euo pipefail
usage() { echo 'Usage: android-emulator.sh <34|36> --boot-check | <absolute executable service-journey>' >&2; exit 2; }
[[ $# -eq 2 ]] || usage
api=$1; journey=$2
[[ "$api" == 34 || "$api" == 36 ]] || usage
if [[ "$journey" != --boot-check ]]; then
  [[ -f "$journey" && -x "$journey" ]] || { echo 'No executable Android journey supplied' >&2; exit 2; }
fi
sdk=/mnt/media/p0-v3/cache/android-sdk
export ANDROID_HOME="$sdk" ANDROID_SDK_ROOT="$sdk"
export ANDROID_AVD_HOME=/mnt/media/p0-v3/cache/android-avd
export ANDROID_USER_HOME=/mnt/media/p0-v3/cache/android-user
export ANDROID_EMULATOR_HOME="$ANDROID_USER_HOME"
adb="$sdk/platform-tools/adb" emulator="$sdk/emulator/emulator"
[[ -x "$adb" && -x "$emulator" && -f "$ANDROID_AVD_HOME/p0v3-api$api.ini" ]] || {
  echo 'v3-only SDK or requested AVD not installed' >&2; exit 1;
}
port=5564
serial=emulator-$port
# Never attach to or terminate an unrelated emulator on this fixed v3-only pair.
[[ -z $(ss -lnt "( sport = :$port or sport = :$((port+1)) )" | tail -n +2) ]] || {
  echo 'v3 emulator ports already in use; refusing to reuse a device' >&2; exit 1;
}
had_adb_server=false
if [[ -n $(ss -lnt '( sport = :5037 )' | tail -n +2) ]]; then had_adb_server=true; fi
if "$adb" devices | grep -q "$serial"; then echo 'v3 AVD already in use; refusing to reuse it' >&2; exit 1; fi
run_id=$(date -u +%Y%m%dT%H%M%SZ)-$api-$$
artifacts=/mnt/media/p0-v3/test-artifacts/android-$run_id
mkdir -p "$(dirname "$artifacts")"
mkdir -m 700 "$artifacts"
launcher=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  launcher=(env)
else
  if ! command -v sudo >/dev/null || ! sudo -n -u "$(id -un)" -g "$(id -gn)" test -w /dev/kvm; then
    echo 'No current /dev/kvm access; re-login after joining kvm group' >&2; exit 1
  fi
  launcher=(sudo -n -u "$(id -un)" -g "$(id -gn)" env)
fi
setsid "${launcher[@]}" ANDROID_HOME="$ANDROID_HOME" ANDROID_SDK_ROOT="$ANDROID_SDK_ROOT" \
  ANDROID_AVD_HOME="$ANDROID_AVD_HOME" ANDROID_USER_HOME="$ANDROID_USER_HOME" \
  ANDROID_EMULATOR_HOME="$ANDROID_EMULATOR_HOME" "$emulator" -avd "p0v3-api$api" \
  -no-window -no-audio -gpu swiftshader_indirect -no-snapshot -no-boot-anim -wipe-data \
  -port "$port" >"$artifacts/emulator.log" 2>&1 & emulator_pid=$!
cleanup() {
  if kill -0 "$emulator_pid" 2>/dev/null; then "$adb" -s "$serial" emu kill >/dev/null 2>&1 || true; fi
  kill -- "-$emulator_pid" 2>/dev/null || true
  wait "$emulator_pid" 2>/dev/null || true
  if [[ "$had_adb_server" == false ]]; then "$adb" kill-server >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
booted=false
for _ in $(seq 1 150); do
  kill -0 "$emulator_pid" 2>/dev/null || { echo "Emulator exited; see $artifacts/emulator.log" >&2; exit 1; }
  if [[ $("$adb" -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r') == 1 ]]; then booted=true; break; fi
  sleep 2
done
[[ "$booted" == true ]] || { echo "Emulator boot timed out; see $artifacts/emulator.log" >&2; exit 1; }
actual=$("$adb" -s "$serial" shell getprop ro.build.version.sdk | tr -d '\r')
[[ "$actual" == "$api" ]] || { echo "Wrong Android API level: $actual" >&2; exit 1; }
if [[ "$journey" == --boot-check ]]; then
  echo "BOOT DIAGNOSTIC ONLY: Android API $api booted on $serial; no app journey passed. Logs: $artifacts"
else
  export P0V3_ANDROID_SERIAL="$serial" P0V3_ANDROID_ADB="$adb" P0V3_ANDROID_API="$api"
  "$journey" >"$artifacts/journey.log" 2>&1 || { echo "Service journey FAILED: $artifacts/journey.log" >&2; exit 1; }
  echo "Android journey exited zero: $artifacts/journey.log (verify meaningful assertions before acceptance)"
fi

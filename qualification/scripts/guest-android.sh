#!/usr/bin/env bash
# Host-side entry point. This lane deliberately never invokes android-emulator.sh.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
if [[ $# != 4 || $EUID == 0 ]]; then
  echo 'Usage (unprivileged): guest-android.sh SDK APK_CACHE PRIVATE_SCRATCH CASE_DIR' >&2
  exit 2
fi
scripts=$(dirname "$(realpath -e -- "$0")")
sdk=$(realpath -e -- "$1"); apks=$(realpath -e -- "$2")
scratch=$(realpath -e -- "$3"); cases=$(realpath -e -- "$4")
[[ -d $sdk && -d $apks && -d $cases && -d $scratch && -O $scratch && $(stat -c %a "$scratch") == 700 ]] || {
  echo 'Refused: scratch must be an owner-only directory (0700).' >&2; exit 2;
}
for input in "$sdk" "$apks" "$cases" "$scripts"; do
  [[ $input != / && $input != "$scratch" && $input != "$scratch/"* && $scratch != "$input/"* ]] || {
    echo 'Refused: inputs must be separate from runtime scratch.' >&2; exit 2;
  }
done
out=$(mktemp -d "$scratch/android-smoke.XXXXXXXX")
printf 'Evidence directory: %s\n' "$out"
result=0
supervisor=
run=
cleanup_runtime() {
  if [[ -n $supervisor ]]; then
    kill -TERM "$supervisor" 2>/dev/null || true
    wait "$supervisor" 2>/dev/null || true
    supervisor=
  fi
  if [[ -n $run ]]; then rm -rf -- "$run/root" "$run/runtime"; fi
}
trap cleanup_runtime EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for api in 34 36; do
  run=$out/api$api
  mkdir "$run" "$run/root" "$run/runtime"
  if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
    printf '{"api":%d,"status":"refused-kvm"}\n' "$api" > "$run/lane.json"
    result=1
  elif (( $(df -PB1 "$run" | awk 'NR==2 {print $4}') < 17179869184 )); then
    printf '{"api":%d,"status":"refused-disk-reserve"}\n' "$api" > "$run/lane.json"
    result=1
  else
    # Kill the namespace's PID 1 on supervisor timeout/exit; all guest and ADB children
    # die with it even if one of them daemonizes. No host-side adb command is used.
    rc=0
    env -i PATH="$PATH" LC_ALL=C timeout -k 10s 16m \
      unshare --user --map-root-user --net --mount --pid --fork --kill-child --propagation private \
      /bin/bash "$scripts/guest-android-isolate.sh" "$run" "$api" "$sdk" "$apks" "$cases" "$scripts" \
      </dev/null >/dev/null 2>&1 &
    supervisor=$!
    wait "$supervisor" || rc=$?
    supervisor=
    if [[ ! -f $run/lane.json ]]; then
      status=refused-isolation-or-bootstrap
      if (( rc == 124 || rc == 137 )); then status=timed-out; fi
      printf '{"api":%d,"status":"%s"}\n' "$api" "$status" > "$run/lane.json"
      result=1
    elif (( rc != 0 )); then
      result=1
    fi
  fi
  cleanup_runtime
  run=
done
exit "$result"

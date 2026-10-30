#!/usr/bin/env bash
# APK provenance, install and launch DIAGNOSTIC ONLY; not a datamancy.net service journey.
set -euo pipefail
[[ -n ${P0V3_ANDROID_ADB:-} && -n ${P0V3_ANDROID_SERIAL:-} ]] || { echo 'Run via android-emulator.sh' >&2; exit 2; }
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
sdk=/mnt/media/p0-v3/cache/android-sdk
cache=/mnt/media/p0-v3/cache/android-apks
manifest="$root/cases/android-apps.json"
[[ -f "$manifest" ]] || exit 1
jq -e '.schemaVersion==1 and .status=="apk-provenance-only-no-client-journeys" and (.apps|length)>=6' "$manifest" >/dev/null
mapfile -t entries < <(jq -r '.apps[] | [.repository,.tag,.asset,.sha256,.signerSha256,.packageName] | @tsv' "$manifest")
[[ ${#entries[@]} -ge 6 ]] || exit 1
for entry in "${entries[@]}"; do
  IFS=$'\t' read -r repository tag asset sha signer package <<<"$entry"
  [[ "$repository" =~ ^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$ && "$tag" =~ ^[a-zA-Z0-9_.-]+$ &&
     "$asset" =~ ^[a-zA-Z0-9_.-]+\.apk$ && "$sha" =~ ^[a-f0-9]{64}$ && "$signer" =~ ^[a-f0-9]{64}$ &&
     "$package" =~ ^[a-zA-Z0-9_.]+$ ]] || { echo 'Malformed APK provenance' >&2; exit 1; }
  path="$cache/${repository//\//_}-$tag-$asset"
  [[ -f "$path" ]] || { echo "Missing pinned APK: $asset" >&2; exit 1; }
  printf '%s  %s\n' "$sha" "$path" | sha256sum --check >/dev/null
  signature=$("$sdk/build-tools/36.0.0/apksigner" verify --print-certs "$path" | awk '/^Signer #1 certificate SHA-256 digest:/ {print $NF; exit}')
  [[ "$signature" == "$signer" ]] || { echo "Signer mismatch: $asset" >&2; exit 1; }
  actual_package=$("$sdk/build-tools/36.0.0/aapt" dump badging "$path" | awk -F "'" '/^package:/ {print $2; exit}')
  [[ "$actual_package" == "$package" ]] || { echo "Package mismatch: $asset" >&2; exit 1; }
  "$P0V3_ANDROID_ADB" -s "$P0V3_ANDROID_SERIAL" install -r "$path" >/dev/null
  "$P0V3_ANDROID_ADB" -s "$P0V3_ANDROID_SERIAL" shell pm list packages | tr -d '\r' | grep -Fx "package:$package" >/dev/null
  "$P0V3_ANDROID_ADB" -s "$P0V3_ANDROID_SERIAL" shell monkey -p "$package" -c android.intent.category.LAUNCHER 1 >/dev/null
  echo "APK LAUNCH DIAGNOSTIC: $package installed and launch intent sent; no server action tested"
done
# A package install or launch is not a user journey; never register this as a case runner.
echo 'NOT ACCEPTED: no Android app login, server action, or restore was exercised.'

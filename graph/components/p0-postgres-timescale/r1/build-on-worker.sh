#!/bin/bash
# Run ONLY on a dedicated disposable build worker, not the P0 appliance or live host.
set -Eeuo pipefail
umask 077
if [[ $# != 4 || $1 != --dedicated-offline-worker ]]; then
    echo "usage: $0 --dedicated-offline-worker ADMISSION_TICKET VERIFIED_INPUT_DIRECTORY NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
recipe=$(realpath "$(dirname "$0")")
ticket=$(realpath "$2")
inputs=$(realpath "$3")
output=$(realpath -m "$4")
# Defense in depth, not attestation. Run only from the isolated worker's console.
[[ $(</sys/class/dmi/id/sys_vendor) == QEMU || $(</sys/class/dmi/id/product_name) == KVM ]]
links=(/sys/class/net/*)
[[ ${#links[@]} == 1 && ${links[0]} == /sys/class/net/lo ]]
worker=$(python3 "$recipe/orchestrate.py" validate-ticket "$ticket")
parent=$(dirname "$output")
test -d "$parent"
test ! -e "$output" && test ! -L "$output"
[[ $(uname -m) == x86_64 ]]
[[ $(buildah --version) == 'buildah version 1.39.3 '* ]]
read -r available < <(df -B1 --output=avail "$parent" | tail -1)
if (( available < 93 * 1024**3 )); then
    echo "need 93 GiB available (including 80 GiB reserve); available=$available bytes" >&2
    exit 1
fi
python3 "$recipe/acquire.py" --verify "$inputs"
work=$(mktemp -d "$parent/.p0-pg-worker.XXXXXXXX")
cleanup() { rm -rf -- "$work"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export TMPDIR="$work/tmp"
mkdir -p "$TMPDIR" "$work/context" "$work/home" "$work/run" "$work/publish"
printf '{"auths":{}}\n' > "$work/auth.json"
for name in postgres gcc; do
    timeout -k 10s 300s skopeo copy --preserve-digests "oci-archive:$inputs/$name.oci" "oci:$work/$name:locked"
done
# Keep Dockerfile context restricted to the pinned artifacts and recipe.
cp -- "$recipe/Containerfile" "$recipe/smoke.sh" "$recipe/inputs.lock.json" "$work/context/"
for file in timescaledb.tar.gz server-dev.deb cmake.tar.gz; do
    cp -- "$inputs/$file" "$work/context/$file"
done
python3 "$recipe/acquire.py" --verify "$inputs"
(cd "$work/context"; sha256sum -- Containerfile smoke.sh inputs.lock.json timescaledb.tar.gz server-dev.deb cmake.tar.gz) > "$work/publish/context.sha256"
# Use isolated private stores and no registry/network in the build. Run on a NIC-less worker.
export HOME="$work/home" XDG_RUNTIME_DIR="$work/run" REGISTRY_AUTH_FILE="$work/auth.json"
b=(buildah --root "$work/store" --runroot "$work/run/store" --storage-driver vfs)
for name in postgres gcc; do
    timeout -k 10s 300s "${b[@]}" pull --quiet --policy=always "oci:$work/$name:locked" > "$work/$name.id"
    image_id=$(<"$work/$name.id")
    [[ $image_id =~ ^(sha256:)?[a-f0-9]{64}$ ]]
    expected=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["images"][sys.argv[2]]["config"][7:])' "$recipe/inputs.lock.json" "$name")
    [[ ${image_id#sha256:} == "$expected" ]]
    "${b[@]}" tag "$image_id" "localhost/p0-input/$name:r1"
done
[[ $(python3 "$recipe/orchestrate.py" validate-ticket "$ticket") == "$worker" ]]
timeout -k 30s 1800s "${b[@]}" build --pull=never --no-cache --network=none --no-hostname --no-hosts --retry=0 \
    --jobs=1 --memory=3g --memory-swap=3g --layers=false --format=oci --timestamp=1795737600 \
    --build-arg SOURCE_DATE_EPOCH=1795737600 --tag localhost/p0-postgres-timescale:r1 \
    "$work/context" 2>&1 | tee "$work/publish/build.log"
grep -Fq 'P0_R1_BUILD_SMOKE: PG17/Timescale hypertable write/read and wrong-role denial' "$work/publish/build.log"
timeout -k 10s 300s "${b[@]}" push --retry 0 --digestfile "$work/publish/manifest.digest" localhost/p0-postgres-timescale:r1 \
    "oci-archive:$work/publish/postgres-timescale.oci:localhost/p0-postgres-timescale:r1"
skopeo inspect --raw "oci-archive:$work/publish/postgres-timescale.oci" > "$work/publish/manifest.json"
skopeo inspect --config "oci-archive:$work/publish/postgres-timescale.oci" > "$work/publish/config.json"
buildah --version > "$work/publish/buildah.version"
python3 - "$worker" > "$work/publish/worker-environment.json" <<'PY'
import hashlib, json, os, subprocess, sys
from pathlib import Path
packages = subprocess.check_output(['/usr/bin/dpkg-query', '-W'], env={**os.environ, 'LC_ALL': 'C'})
print(json.dumps({'worker': sys.argv[1], 'bootId': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
    'kernel': os.uname().release, 'osReleaseSha256': hashlib.sha256(Path('/etc/os-release').read_bytes()).hexdigest(),
    'packagesSha256': hashlib.sha256(packages).hexdigest()}))
PY
python3 "$recipe/compare.py" record "$work/publish" "$worker"
(cd "$work/publish"; sha256sum -- postgres-timescale.oci manifest.json config.json > SHA256SUMS)
actual="sha256:$(sha256sum "$work/publish/manifest.json" | cut -d ' ' -f1)"
[[ $actual == "$(<"$work/publish/manifest.digest")" ]]
mkdir -m 700 -- "$output"
for file in "$work/publish/"*; do mv -T -- "$file" "$output/$(basename "$file")"; done
printf 'built (not admitted): %s\n' "$actual"

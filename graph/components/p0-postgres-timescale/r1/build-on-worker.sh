#!/bin/bash
# Run ONLY on a dedicated disposable build worker, not the P0 appliance or live host.
set -Eeuo pipefail
umask 077
if [[ $# != 3 ]]; then
    echo "usage: $0 WORKER_LABEL INPUT_DIRECTORY NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
recipe=$(realpath "$(dirname "$0")")
worker=$1
inputs=$(realpath "$2")
output=$(realpath -m "$3")
parent=$(dirname "$output")
test -d "$parent"
test ! -e "$output" && test ! -L "$output"
work=$(mktemp -d "$parent/.p0-pg-worker.XXXXXXXX")
cleanup() { rm -rf -- "$work"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export TMPDIR="$work/tmp"
mkdir -p "$TMPDIR" "$work/context" "$work/home" "$work/run" "$work/publish"
printf '{"auths":{}}\n' > "$work/auth.json"
for name in postgres gcc; do
    skopeo copy "oci-archive:$inputs/$name.oci" "oci:$work/$name:locked"
done
# Keep the Dockerfile context limited to build inputs.
cp -- "$recipe/Containerfile" "$recipe/smoke.sh" "$recipe/inputs.lock.json" "$work/context/"
for file in timescaledb.tar.gz server-dev.deb cmake.tar.gz; do
    cp -- "$inputs/$file" "$work/context/$file"
done
(cd "$work/context"; sha256sum -- Containerfile smoke.sh inputs.lock.json timescaledb.tar.gz server-dev.deb cmake.tar.gz) > "$work/publish/context.sha256"
# Use isolated private stores and no registry/network in the build. Run on a NIC-less worker.
export HOME="$work/home" XDG_RUNTIME_DIR="$work/run" REGISTRY_AUTH_FILE="$work/auth.json"
b=(buildah --root "$work/store" --runroot "$work/run/store" --storage-driver vfs)
for name in postgres gcc; do
    "${b[@]}" pull --quiet --policy=always "oci:$work/$name:locked" > "$work/$name.id"
    image_id=$(<"$work/$name.id")
    "${b[@]}" tag "$image_id" "localhost/p0-input/$name:r1"
done
"${b[@]}" build --pull=never --no-cache --network=none --no-hostname --no-hosts --retry=0 \
    --layers=false --format=oci --timestamp=1795737600 \
    --build-arg SOURCE_DATE_EPOCH=1795737600 --tag localhost/p0-postgres-timescale:r1 \
    "$work/context" 2>&1 | tee "$work/publish/build.log"
"${b[@]}" push --retry 0 --digestfile "$work/publish/manifest.digest" localhost/p0-postgres-timescale:r1 \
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
(cd "$work/publish"; sha256sum -- postgres-timescale.oci manifest.json config.json > SHA256SUMS)
mkdir -m 700 -- "$output"
for file in "$work/publish/"*; do mv -T -- "$file" "$output/$(basename "$file")"; done
printf 'built (not admitted): %s\n' "$(<"$output/manifest.digest")"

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
# Use isolated private stores and no registry/network in the build. Run on a NIC-less worker.
export HOME="$work/home" XDG_RUNTIME_DIR="$work/run" REGISTRY_AUTH_FILE="$work/auth.json"
b=(buildah --root "$work/store" --runroot "$work/run/store" --storage-driver vfs)
for name in postgres gcc; do
    "${b[@]}" pull --quiet --policy=always "oci:$work/$name:locked" > "$work/$name.id"
    image_id=$(<"$work/$name.id")
    "${b[@]}" tag "$image_id" "localhost/p0-input/$name:r1"
done
"${b[@]}" build --pull=never --no-cache --network=none --no-hostname --no-hosts --retry=0 \
    --runtime /usr/bin/crun --layers=false --format=oci --timestamp=1795737600 \
    --build-arg SOURCE_DATE_EPOCH=1795737600 --tag localhost/p0-postgres-timescale:r1 \
    "$work/context" 2>&1 | tee --output-error=warn "$work/publish/build.log" || {
    status=${PIPESTATUS[0]}
    (( status == 0 )) || exit "$status"
    rm -f -- "$work/publish/build.log" # Do not pass off an incomplete log as build evidence.
}
"${b[@]}" push --retry 0 localhost/p0-postgres-timescale:r1 \
    "oci-archive:$work/publish/postgres-timescale.oci:localhost/p0-postgres-timescale:r1"
# Re-import the exported archive into a separate store, then test without changing it.
# All writable layers, PostgreSQL state and the synthetic dump remain in this worker.
verify=(buildah --root "$work/test-store" --runroot "$work/run/test-store" --storage-driver vfs)
{
    sha256sum "$work/publish/postgres-timescale.oci"
    tested=$("${verify[@]}" pull --quiet --policy=always "oci-archive:$work/publish/postgres-timescale.oci")
    container=$("${verify[@]}" from --pull=never "$tested")
    "${verify[@]}" copy --chmod 0755 "$container" "$recipe/smoke.sh" /tmp/p0-r1-smoke.sh
    "${verify[@]}" config --user 999:999 "$container"
    "${verify[@]}" run --network none --runtime /usr/bin/crun "$container" -- /bin/sh /tmp/p0-r1-smoke.sh
} 2>&1 | tee "$work/publish/sql-restore.log"
# These sidecars feed the standalone comparison, not the image build. Never publish a partial one.
record() {
    local file=$1; shift
    if "$@" > "$work/publish/$file"; then return 0; fi
    rm -f -- "$work/publish/$file"
    printf 'optional worker record unavailable: %s\n' "$file" >&2
}
context_hashes() (cd "$work/context" && sha256sum -- Containerfile smoke.sh inputs.lock.json timescaledb.tar.gz server-dev.deb cmake.tar.gz)
record context.sha256 context_hashes
record manifest.json skopeo inspect --raw "oci-archive:$work/publish/postgres-timescale.oci"
record manifest.digest skopeo manifest-digest "$work/publish/manifest.json"
record config.json skopeo inspect --config "oci-archive:$work/publish/postgres-timescale.oci"
record buildah.version buildah --version
record worker-environment.json python3 - "$worker" <<'PY'
import hashlib, json, os, subprocess, sys
from pathlib import Path
packages = subprocess.check_output(['/usr/bin/dpkg-query', '-W'], env={**os.environ, 'LC_ALL': 'C'})
print(json.dumps({'worker': sys.argv[1], 'bootId': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
    'kernel': os.uname().release, 'osReleaseSha256': hashlib.sha256(Path('/etc/os-release').read_bytes()).hexdigest(),
    'packagesSha256': hashlib.sha256(packages).hexdigest()}))
PY
output_hashes() (cd "$work/publish" && sha256sum -- postgres-timescale.oci manifest.json config.json)
record SHA256SUMS output_hashes
mkdir -m 700 -- "$output"
for file in "$work/publish/"*; do mv -T -- "$file" "$output/$(basename "$file")"; done
printf 'built: %s/postgres-timescale.oci\n' "$output"

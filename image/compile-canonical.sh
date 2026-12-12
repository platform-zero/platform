#!/usr/bin/env bash
# Java 21 and skopeo only; no image pulls, engine, or VM on the build host.
set -euo pipefail
[[ $# == 3 ]] || { echo 'usage: compile-canonical.sh SELECTION OCI_DIR OUTPUT_DIR' >&2; exit 2; }
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
selection=$(realpath -e -- "$1")
oci=$(realpath -e -- "$2")
# Resolve the parent, not the final component (an existing symlink is not a new output).
output=$(realpath -e -- "$(dirname -- "$3")")/$(basename -- "$3")
skopeo=${SKOPEO:-skopeo}
cached=${HOME}/.local/state/p0-smoke/expand.5vipS0xW/tools/usr/bin/skopeo
if [[ -z ${SKOPEO:-} ]] && ! command -v skopeo >/dev/null && [[ -x $cached ]]; then
    skopeo=$cached
fi
skopeo=$(realpath -e -- "$(command -v -- "$skopeo")")
cd -- "$repo"
# The JavaExec task reads class directories, not an immutable jar. A second
# image build must not invalidate them while this compiler is running.
mkdir -p .gradle
exec 9>.gradle/p0-canonical-build.lock
flock -x 9
exec ./gradlew --offline --console=plain :compileCanonicalGuest \
    -Pkotlin.compiler.execution.strategy=in-process "-Dorg.gradle.jvmargs=-Xmx${P0_GRADLE_HEAP:-5g}" \
    "-PcanonicalSelection=$selection" "-PcanonicalOciDir=$oci" "-PcanonicalOutputDir=$output" \
    "-PcanonicalSkopeo=$skopeo"

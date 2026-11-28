#!/usr/bin/env bash
# One off-guest release path: a bundle alone, or that exact bundle seeded into a UEFI image.
set -euo pipefail
usage() {
    echo 'usage: build-profile.sh bundle PROFILE GRAPH_ROOT OCI_DIR SEQUENCE OUTPUT_DIR' >&2
    echo '       build-profile.sh image  PROFILE GRAPH_ROOT OCI_DIR SEQUENCE OUTPUT_DIR BASE_TAR EPOCH' >&2
    exit 2
}
case ${1:-} in
    bundle) [[ $# == 6 ]] || usage ;;
    image) [[ $# == 8 ]] || usage ;;
    *) usage ;;
esac
mode=$1 profile=$2 graph=$3 oci=$4 sequence=$5 output=$6
[[ ! -e $output && ! -L $output && $output != */ ]] || { echo 'output must be a new directory' >&2; exit 2; }
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$here/..
tasks=(:compiler:slice:installDist)
if [[ $mode == image ]]; then tasks+=(:runtime:installDist); fi
"$repo/gradlew" -p "$repo" --offline "${tasks[@]}"
compiler=$repo/compiler/slice/build/install/p0-slice-compiler/bin/p0-slice-compiler
runtime=$repo/runtime/build/install/p0-runtime
umask 077
work=$(mktemp -d --tmpdir="$(dirname -- "$output")" .p0-profile.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/tmp"
export TMPDIR="$work/tmp" # OCI tooling and image assembly must not use the system tmpfs.
"$compiler" "$profile" "$graph" "$oci" "$sequence" "$work/release"
if [[ $mode == image ]]; then
    "$here/build-debian13.sh" "$7" "$runtime" "$work/release/bundle" "$8" "$work/release/p0-debian13.qcow2"
fi
mv -T --no-clobber -- "$work/release" "$output"
[[ ! -e $work/release ]] || { echo 'output already exists' >&2; exit 1; }

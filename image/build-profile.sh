#!/usr/bin/env bash
# One off-guest release path: a bundle alone, or that exact bundle seeded into a UEFI image.
set -euo pipefail
usage() {
    echo 'usage: build-profile.sh bundle PROFILE GRAPH_ROOT OCI_DIR SEQUENCE PRIVATE_KEY_DER OUTPUT_DIR' >&2
    echo '       build-profile.sh image  PROFILE GRAPH_ROOT OCI_DIR SEQUENCE PRIVATE_KEY_DER OUTPUT_DIR BASE_TAR BASE_SHA256 PUBLIC_KEY_DER EPOCH' >&2
    exit 2
}
case ${1:-} in
    bundle) [[ $# == 7 ]] || usage ;;
    image) [[ $# == 11 ]] || usage ;;
    *) usage ;;
esac
mode=$1 profile=$2 graph=$3 oci=$4 sequence=$5 key=$6 output=$7
[[ ! -e $output && ! -L $output && $output != */ ]] || { echo 'output must be a new directory' >&2; exit 2; }
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
compiler=$here/../compiler/slice/build/install/p0-slice-compiler/bin/p0-slice-compiler
runtime=$here/../runtime/build/install/p0-runtime
umask 077
work=$(mktemp -d --tmpdir="$(dirname -- "$output")" .p0-profile.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/tmp"
export TMPDIR="$work/tmp" # OCI tooling and image assembly must not use the system tmpfs.
"$compiler" "$profile" "$graph" "$oci" "$sequence" "$key" "$work/release"
if [[ $mode == image ]]; then
    "$here/build-debian13.sh" "$8" "$9" "$runtime" "$work/release/bundle" "${10}" "${11}" "$work/release/p0-debian13.qcow2"
fi
mv -T --no-clobber -- "$work/release" "$output"
[[ ! -e $work/release ]] || { echo 'output already exists' >&2; exit 1; }

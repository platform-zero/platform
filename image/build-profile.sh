#!/usr/bin/env bash
# Compile once off-guest; embed that exact canonical bundle when building a VM.
set -euo pipefail
usage() {
    echo 'usage: build-profile.sh bundle SELECTION OCI_DIR OUTPUT_DIR' >&2
    echo '       build-profile.sh image  SELECTION OCI_DIR OUTPUT_DIR BASE_TAR EPOCH' >&2
    echo '       build-profile.sh policy [commission-policy.py options] NEW_PUBLIC_POLICY_FILE' >&2
    exit 2
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
case ${1:-} in
    policy) shift; exec python3 "$here/commission-policy.py" "$@" ;;
    bundle) [[ $# == 4 ]] || usage ;;
    image) [[ $# == 6 ]] || usage ;;
    *) usage ;;
esac
mode=$1 selection=$2 oci=$3 output=$4
[[ ! -e $output && ! -L $output && $output != */ ]] || { echo 'output must be a new directory' >&2; exit 2; }
umask 077
work=$(mktemp -d --tmpdir="$(dirname -- "$output")" .p0-profile.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/tmp" "$work/release"
export TMPDIR="$work/tmp" # Use the caller's chosen disk rather than the system tmpfs.
"$here/compile-canonical.sh" "$selection" "$oci" "$work/release/bundle"
if grep -Fxq full-stack-sso-roster "$work/release/bundle/site-policy.list"; then
    python3 -B "$here/../qualification/full_stack/pack.py" "$work/release/bundle"
elif grep -Fxq workplace-roster "$work/release/bundle/site-policy.list"; then
    python3 -B "$here/../qualification/full_stack/pack.py" --workplace "$work/release/bundle"
elif grep -Fxq lane-review-roster "$work/release/bundle/site-policy.list"; then
    python3 -B "$here/../qualification/full_stack/pack.py" --lane-review "$work/release/bundle"
fi
if [[ $mode == image ]]; then
    "$here/build-debian13.sh" "$5" "$work/release/bundle" "$6" "$work/release/p0-debian13.qcow2"
fi
# Persist the complete release tree before the atomic directory handoff.
find "$work/release" -depth \( -type f -o -type d \) -exec sync -- {} +
mv -T --no-clobber -- "$work/release" "$output"
[[ ! -e $work/release ]] || { echo 'output already exists' >&2; exit 1; }
sync -- "$(dirname -- "$output")"

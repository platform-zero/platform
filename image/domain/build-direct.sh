#!/usr/bin/env bash
# Explicit single-app DoneTick native deployment; never reuse an SSO site disk.
set -euo pipefail
[[ $# == 4 ]] || { echo 'usage: build-direct.sh OCI_DIR NEW_OUTPUT BASE_TAR EPOCH' >&2; exit 2; }
[[ ! -e $2 && ! -L $2 && $2 != */ ]] || { echo 'new output directory required' >&2; exit 2; }
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d --tmpdir="$(dirname -- "$2")" .p0-direct.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/release"
cp "$here/../../qualification/journeys/donetick/stack-direct.json" "$work/release/selection.json"
"$here/../build-profile.sh" bundle "$work/release/selection.json" "$1" "$work/private"
python3 -B "$here/direct.py" "$work/private/bundle" "$work/release/bundle"
python3 -B "$here/../tests/check-input-bindings.py" "$work/release/bundle"
"$here/../build-debian13.sh" "$3" "$work/release/bundle" "$4" "$work/release/domain.qcow2"
(cd "$work/release" && qemu-img check domain.qcow2 && sha256sum domain.qcow2 > image.sha256)
mv -T --no-clobber "$work/release" "$2"
[[ ! -e $work/release ]]

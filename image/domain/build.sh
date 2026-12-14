#!/usr/bin/env bash
# Explicit disposable SSO deployment, not a runtime switch on the private image.
set -euo pipefail
[[ $# == 5 ]] || { echo 'usage: build.sh OCI_DIR ADAPTERS NEW_OUTPUT BASE_TAR EPOCH' >&2; exit 2; }
[[ ! -e $3 && ! -L $3 && $3 != */ ]] || { echo 'new output directory required' >&2; exit 2; }
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d --tmpdir="$(dirname -- "$3")" .p0-domain.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/release"
python3 -IB - "$here/../../qualification/full_stack" > "$work/release/selection.json" <<'PY'
import json,sys
sys.path.insert(0,sys.argv[1])
from catalog import selection
print(json.dumps(selection(),sort_keys=True))
PY
"$here/../build-profile.sh" bundle "$work/release/selection.json" "$1" "$work/private"
python3 -B "$here/project.py" "$work/private/bundle" "$2" "$work/release/bundle"
python3 -B "$here/../tests/check-input-bindings.py" "$work/release/bundle"
"$here/../build-debian13.sh" "$4" "$work/release/bundle" "$5" "$work/release/domain.qcow2"
(cd "$work/release" && qemu-img check domain.qcow2 && sha256sum domain.qcow2 > image.sha256)
mv -T --no-clobber "$work/release" "$3"
[[ ! -e $work/release ]]

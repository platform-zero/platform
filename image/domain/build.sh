#!/usr/bin/env bash
# Ordinary builds remain disposable SSO. Operator images exclude fixture
# templates and must pass both image locks before publication.
set -euo pipefail
operator=false
if [[ ${1:-} == --with-operator ]]; then operator=true; shift; fi
[[ $# == 5 ]] || { echo 'usage: build.sh [--with-operator] OCI_DIR ADAPTERS NEW_OUTPUT BASE_TAR EPOCH' >&2; exit 2; }
[[ ! -e $3 && ! -L $3 && $3 != */ ]] || { echo 'new output directory required' >&2; exit 2; }
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d --tmpdir="$(realpath -e -- "$(dirname -- "$3")")" .p0-domain.XXXXXXXX)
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
if $operator; then
    (
        cd -- "$here/../.."
        exec 9>.gradle/p0-canonical-build.lock
        flock -x 9
        ./gradlew --offline --console=plain :exportOperatorProfile \
            -Pkotlin.compiler.execution.strategy=in-process "-Dorg.gradle.jvmargs=-Xmx${P0_GRADLE_HEAP:-5g}" \
            "-PoperatorReviewBundle=$work/release/bundle" "-PoperatorReviewOutput=$work/export"
    )
    python3 -B "$here/owner_package.py" "$work/release/bundle" "$work/export"
    python3 -B "$here/fixtures.py" "$work/release/bundle" "$work/release/qualification.tar"
fi
python3 -IB "$here/../check-input-bindings.py" "$work/release/bundle"
"$here/../build-debian13.sh" "$4" "$work/release/bundle" "$5" "$work/release/domain.qcow2"
if $operator; then
    # Enforce the real host mode outside the assembler's fakeroot session.
    chmod 0400 "$work/release/domain.qcow2"
    python3 -B "$here/install.py" --check-image "$work/release/bundle" "$work/release/domain.qcow2"
fi
(cd "$work/release" && qemu-img check domain.qcow2 && sha256sum domain.qcow2 > image.sha256)
find "$work/release" -depth \( -type f -o -type d \) -exec sync -- {} +
mv -T --no-clobber "$work/release" "$3"
[[ ! -e $work/release ]]
sync -- "$(dirname -- "$3")"

#!/bin/bash
# Copy only public committed source and explicitly listed service files. No git
# worktree, install, boot, service, real credential or controller invocation.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd -P); lane=$(git -C "$here" rev-parse --show-toplevel)
work=$(mktemp -d /tmp/ntfy-source.XXXXXXXX); trap 'rm -rf -- "$work"' EXIT
src=$work/src;mkdir "$src"
rev=$(git -C "$lane" rev-parse --verify 'HEAD^{commit}')
git -C "$lane" archive "$rev" | tar -x -C "$src"
proposal=$src/qualification/proposals/ntfy
apply() { patch --directory="$src" --batch --forward --fuzz=0 -s -p1 < "$proposal/$1"; }
apply guest.diff; apply host.diff
cp "$proposal/"{ntfy_original.py,ntfy_observe.py,native-contract.json} "$src/image/guest/"
cp "$proposal/"{test_original.py,test_custody.py,stage_model.py} "$src/image/guest/"; cp "$proposal/"{control_driver.cjs,test_host.py,test_v2.py,model_db.py} "$src/qualification/runners/"
cd "$src"
python3 -IB - <<'PY'
from pathlib import Path
for f in ('image/guest/ntfy_original.py','image/guest/ntfy_observe.py','image/commission-policy.py','image/test-private-browser-transport.py','qualification/scripts/qualified-runner.py','qualification/runners/appliance_keycloak_case.py','qualification/runners/guest_ntfy_host.py'):compile(Path(f).read_bytes(),f,'exec')
PY
for f in image/{build-debian13{,-base}.sh,guest/{prepare-site,owner-access,site-commission,site-render}.sh,tests/private-browser-transport.sh}; do bash -n "$f"; done
# The additional historical-diff control uses git show on two fixed source commits.
# Run committed test code, without loading Python modules from the developer tree.
unshare --user --map-current-user --net -- env GIT_DIR="$(git -C "$lane" rev-parse --absolute-git-dir)" python3 -B "$proposal/test_proposal.py"
export CONTROL_STAGED=$work/staged-control-only
unshare --user --map-auto --map-root-user --mount --net --propagation private -- sh -ec 'mount -t tmpfs -o mode=0755 tmpfs /run; for p in /var/lib /usr/share /usr/libexec; do mount -t tmpfs -o mode=0755 tmpfs "$p"; done; python3 -B image/guest/test_custody.py; python3 -B image/guest/test_original.py; python3 -B image/guest/stage_model.py "$CONTROL_STAGED"'
unshare --user --map-current-user --net -- python3 -B qualification/runners/test_host.py
unshare --user --map-current-user --net -- python3 -B qualification/runners/test_v2.py
unshare --user --map-current-user --net -- node --test qualification/runners/test_guest_ntfy.cjs | tail -9

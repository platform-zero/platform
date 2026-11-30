#!/bin/sh
# Applies the coordinator proposal only to disposable source copies. No product runtime.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
qual=$(CDPATH='' cd -- "$here/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
audit=qualification/coordination/browser-audit
mkdir -p qualification/runners "$audit"
for f in jupyterhub-browser.py a08_collaboration.py test_home_phase_hub_predecessor.py; do
    cp "$qual/runners/$f" qualification/runners/
done
cp "$here/jupyterhub_controls.py" "$audit/"
git apply --check "$here/proposals/jupyterhub.patch"
git apply "$here/proposals/jupyterhub.patch"
python3 -IB "$audit/jupyterhub_controls.py" -v
python3 -IB qualification/runners/test_home_phase_hub_predecessor.py -v

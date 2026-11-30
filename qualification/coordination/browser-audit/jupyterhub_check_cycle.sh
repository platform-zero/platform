#!/bin/sh
# Source integration only. No service, image, browser or kernel is started.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
t=$(mktemp -d); trap 'rm -rf -- "$t"' EXIT
# Only committed public source. Do not copy local case files or other worktrees.
git -C "$root" archive HEAD > "$t/source.tar"
mkdir "$t/tree"; cd "$t/tree"; tar -xf "$t/source.tar"; git init -q
# Seed only the shared proposal preimages (some files are added by the patch).
a=qualification/coordination/browser-audit
for patch in "$a/proposals/jupyterhub.patch" "$a/proposals/jupyterhub-roster.patch" "$a/proposals/jupyterhub-v2.patch"; do
    git apply --numstat "$patch" | cut -f3 | while IFS= read -r f; do if test -e "$f"; then git add -- "$f"; fi; done
    git apply --index "$patch"
done
for f in qualification/runners/guest_jupyterhub* "$a"/jupyterhub_cycle_controls.py "$a"/jupyterhub_page_double.cjs; do git add -- "$f"; done
bash -n image/tests/private-browser-transport.sh
python3 -IB "$a/jupyterhub_cycle_controls.py" -v
node --test qualification/runners/test_guest_jupyterhub.cjs qualification/runners/test_guest_jupyterhub_kernel.cjs
python3 -IB "$a/jupyterhub_controls.py" -v
python3 -IB qualification/runners/test_home_phase_hub_predecessor.py -v

#!/bin/bash
# Review the actual committed integration tree. No component launch or policy input.
set -euo pipefail
umask 077
repo=$(git rev-parse --show-toplevel); cd "$repo"
rev=$(git rev-parse --verify 'HEAD^{commit}')
lane=image/tests/private-browser-seafile
scratch=$(mktemp -d); trap 'rm -rf -- "$scratch"' EXIT
# Archive only tracked public inputs at one revision. Never import a lane diff,
# worker scratch, an earlier helper, or a new pin from the bytes under test.
git archive "$rev" -- "$lane" qualification/runners image/guest \
  graph/resources/fragments/v3/canonical/r10/generated-caddy.json | tar -x -C "$scratch"
(cd "$scratch/$lane"
 /usr/bin/python3 -IB -c 'import sys;sys.path.insert(0,".");import admission;admission.source_closure()'
 for t in test-policy.py test-stopped-tree.py test-host-phases.py; do /usr/bin/python3 -IB "$t"; done
 cd "$scratch/qualification/runners"
 /usr/bin/python3 -B test_guest_seafile_identity.py
 /usr/bin/python3 -B test_guest_owner_mail.py
 /usr/bin/node --test test_guest_seafile.cjs test_guest_seafile_identity.cjs)
printf 'seafile-merged-source-controls-ok %s (not native or appliance evidence)\n' "$rev"

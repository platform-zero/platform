#!/bin/bash
# Composed PUBLIC source only. No case, bundle, queue, engine, browser or VM invocation.
set -euo pipefail
umask 077
repo=$(git rev-parse --show-toplevel); cd "$repo"
base=9933c23ed702bfff19770dc1cfa15dae3a105f93
fork=7edd029ab43b95e1119140636ef1e6dfcec68a37
rev=$(git rev-parse HEAD); lane=image/tests/private-browser-seafile
[[ -z $(git status --porcelain) && $(git merge-base "$base" "$rev") == "$fork" ]]
scratch=$(mktemp -d -- "$repo/.seafile-source-review.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
# Exact base prerequisites, including shared pins/controls. Compose the WHOLE
# branch delta (not handpicked runner bytes); fail on any out-of-scope patch.
for path in $(git diff --name-only "$fork" "$rev"); do
  case $path in image/tests/private-browser-seafile/*|qualification/coordination/handoff-seafile.md|qualification/coordination/browser-audit/seafile.md|qualification/runners/guest_seafile_*.cjs|qualification/runners/test_guest_seafile*.cjs) ;;
    *) exit 1;;
  esac
done
git archive "$base" -- qualification/runners qualification/coordination/handoff-seafile.md image/guest \
  graph/resources/fragments/v3/canonical/r10/generated-caddy.json | tar -x -C "$scratch"
git diff --binary "$fork" "$rev" > "$scratch/lane.patch"
(cd "$scratch"; patch --batch --fuzz=0 -s -p1 < lane.patch; cd "$lane";
 /usr/bin/python3 -IB -c 'import sys;sys.path.insert(0,".");import admission;admission.source_closure()';
 for t in test-policy.py test-stopped-tree.py test-host-phases.py; do /usr/bin/python3 -IB "$t"; done
 cd "$scratch/qualification/runners"
 /usr/bin/python3 -B test_guest_seafile_identity.py
 /usr/bin/python3 -B test_guest_owner_mail.py
 /usr/bin/node --test test_guest_seafile.cjs test_guest_seafile_identity.cjs)
printf '%s\n' 'seafile-composed-source-controls-ok (not native or appliance evidence)'

#!/usr/bin/env bash
# Unprivileged, source-only. No image, VM, network service, site or browser input.
set -euo pipefail
umask 077
repo=$(git -C "$(dirname -- "$0")" rev-parse --show-toplevel)
patch=$repo/qualification/coordination/browser-audit/proposals/qbittorrent-cold-cut.patch
test "$(id -u)" != 0
work=$(mktemp -d "$repo/.qbt-check.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
git -C "$repo" archive HEAD | tar -x -C "$work"
cd "$work"
export GIT_CEILING_DIRECTORIES="$repo" PYTHONDONTWRITEBYTECODE=1
git apply --check "$patch"
git apply --whitespace=error "$patch"
for src in image/{build-debian13-base.sh,guest/site-commission.sh,tests/private-browser-transport.sh}; do bash -n "$src"; done
python3 -B image/tests/private-browser-searxng/test-integration.py
python3 -B image/tests/test-private-browser-lifecycle.py Lifecycle.test_scoped_adapter_receives_only_checked_strict_results_and_stopped_source Lifecycle.test_qemu_topology_policy_and_grace_order Lifecycle.test_guest_handoff_shell_does_not_open_owner_file_after_first_use Lifecycle.test_perl_wire_separates_legacy_first_use_and_identity_only
cd qualification/runners
python3 -B -m unittest test_qbittorrent_host_entry test_qbittorrent_fixture test_qbittorrent_browser_contract test_a12_qbittorrent_phase_contract test_appliance_keycloak_case test_home_phase_observability_browser.OriginalBrowserFaults.test_private_webui_same_hash_history_and_no_public_swarm
node --test test_guest_qbittorrent.cjs

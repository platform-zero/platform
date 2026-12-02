#!/bin/bash
# Quick cross-lane regression for committed browser source, not admission or a case runner.
set -euo pipefail
umask 077
root=$(git rev-parse --show-toplevel)
rev=$(git -C "$root" rev-parse --verify 'HEAD^{commit}')
work=$(mktemp -d); trap 'rm -rf -- "$work"' EXIT
mkdir "$work/src" "$work/home"
git -C "$root" archive "$rev" | tar -x -C "$work/src"
# The small lifecycle controls use age and age-keygen on disposable file fixtures.
for tool in age age-keygen /usr/sbin/mke2fs /usr/sbin/e2fsck certutil; do command -v "$tool" >/dev/null; done
unshare --user --map-current-user --net -- env -i HOME="$work/home" PATH="$PATH" LANG=C.UTF-8 \
  bash --noprofile --norc -se -- "$work/src" <<'OFFLINE'
set -eu
cd "$1"
r=qualification/runners; t=qualification/tests
python3 -IB "$r/keycloak-form-control.py"
# Load each module in its own interpreter. Some controls are discoverable tests
# but have no __main__; invoking the file directly would silently run zero tests.
for file in "$r"/test_{guest_keycloak_browser,d05_identity_browser,appliance_keycloak_case,wikijs_appliance,guest_seafile_identity,guest_owner_mail,a12_searxng_phase_contract,donetick_browser,erpnext_browser,forgejo_browser,firefly_browser,homeassistant_browser,jupyter_notebook_browser_audit,livekit_browser_boundary,onlyoffice_browser_control,grafana_browser_audit,element_browser_audit,searxng_browser_oracle,alertmanager_browser_detail}.py \
  "$t"/test_{guest_case_inventory,mastodon_browser_audit,matrix_authentication_service_browser,sogo_qualified}.py \
  "$t"/test_{forgejo_v2_review,qbittorrent_v2_transport}.py \
  qualification/scripts/test_planka_adapters.py image/tests/test-private-browser-lifecycle.py \
  image/tests/test-site-recovery-provision.py image/tests/private-browser-searxng/test-integration.py; do
  python3 -IB - "$file" <<'PY'
import importlib.util, pathlib, sys, unittest
p=pathlib.Path(sys.argv[1]).resolve()
sys.path[:0]=[str(p.parent),str(pathlib.Path('qualification/runners').resolve())]
spec=importlib.util.spec_from_file_location('merged_offline_test',p)
module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
suite=unittest.defaultTestLoader.loadTestsFromModule(module)
if suite.countTestCases()==0: raise SystemExit('No tests: '+p.name)
print(p.name,flush=True)
r=unittest.TextTestRunner(verbosity=0).run(suite)
if not r.wasSuccessful() or r.skipped: raise SystemExit(1)
PY
done
# Explicit test files: test_guest_jupyter_notebook.cjs is a child I/O model
# requiring a phase argument, not a Node test. Its composed caller is separate.
node --test --test-concurrency=1 --test-reporter=tap \
  "$r"/test_guest_{alertmanager,donetick_tasks,element_chat,erpnext,firefly,forgejo,grafana,homeassistant,jupyterhub,jupyterhub_kernel,ntfy,onlyoffice,onlyoffice_phase,prometheus_history,prometheus_phase,qbittorrent,seafile,seafile_identity}.cjs \
  "$t"/test_{guest_mas_account,guest_sogo,mastodon_composer}.cjs \
  "$t"/test-element-first-use-boundary.cjs "$t"/test-element-http-provenance-model.cjs \
  "$t"/test-element-mail-navigation-model.cjs "$t"/test-element-direct-read-model.cjs \
  "$t"/test-element-preflight-model.cjs "$t"/test-jupyterhub-oauth-denial-model.cjs \
  qualification/scripts/test_guest_planka.cjs
OFFLINE
printf 'Consolidated browser source regression OK: %s (offline only)\n' "$rev"

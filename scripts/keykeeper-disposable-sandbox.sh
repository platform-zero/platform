#!/usr/bin/env bash
# Local component test ONLY: fake credentials, real disposable OpenBao KV-v2, Playwright.
# This does not run SSO, datamancy.net, backup/restore, or the 2/2 release gate.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
# Historical app probe only: do not allocate artifacts or start Bao for a missing app.
[[ -x "$root/keykeeper/gradlew" ]] || { printf 'Retired Keykeeper checkout unavailable; use the native OpenBao journeys\n' >&2; exit 1; }
bao=${BAO_BIN:-/mnt/media/p0-v3/cache/openbao/v2.7.2/bin/bao}
[[ -x "$bao" ]] || { printf 'Verified OpenBao binary missing: %s\n' "$bao" >&2; exit 1; }
# Derived from the signed v2.7.2 release checksums archive; an override requires its own explicit digest.
expected_bao_sha=${BAO_SHA256:-9c5f36287c673f386e1533e9c044169a248e4ee50dd54810fa766e95bd41b788}
actual_bao_sha=$(sha256sum "$bao" | cut -d' ' -f1)
[[ "$expected_bao_sha" == "$actual_bao_sha" ]] || { printf 'OpenBao binary checksum mismatch\n' >&2; exit 1; }
command -v python3 >/dev/null
command -v curl >/dev/null
command -v setsid >/dev/null
export JAVA_HOME=${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}
export GRADLE_USER_HOME=${GRADLE_USER_HOME:-/mnt/media/p0-v3/cache/gradle-user}
export PLAYWRIGHT_BROWSERS_PATH=${PLAYWRIGHT_BROWSERS_PATH:-/mnt/media/p0-v3/cache/ms-playwright}
run_id=$(python3 -c 'import secrets; print(secrets.token_hex(8))')
artifacts=/mnt/media/p0-v3/test-artifacts/keykeeper-sandbox-$run_id
mkdir -m 700 -p "$artifacts"
# Ports are only selected on loopback; verify our child survives startup before using them.
ports=$(python3 - <<'PY'
import socket
s1, s2 = socket.socket(), socket.socket()
s1.bind(('127.0.0.1', 0)); s2.bind(('127.0.0.1', 0))
print(s1.getsockname()[1], s2.getsockname()[1])
s1.close(); s2.close()
PY
)
read -r bao_port web_port <<<"$ports"
export BAO_ADDR="http://127.0.0.1:$bao_port"
export BAO_TOKEN="fake-root-$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
export KEYKEEPER_BAO_URL="$BAO_ADDR" KEYKEEPER_BAO_MOUNT="keykeeper-test-$run_id" KEYKEEPER_BAO_TOKEN="$BAO_TOKEN"
export KEYKEEPER_TEST_ISSUER=disposable-test-issuer KEYKEEPER_TEST_SUBJECT=owner KEYKEEPER_TEST_KIND=HUMAN
export KEYKEEPER_TEST_AGENT_SUBJECT=agent
export KEYKEEPER_TEST_TOKEN="owner-fake-$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
export KEYKEEPER_TEST_AGENT_TOKEN="agent-fake-$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
export KEYKEEPER_PORT="$web_port"
export KEYKEEPER_SANDBOX_URL="http://127.0.0.1:$web_port"
export KEYKEEPER_SANDBOX_OWNER_TOKEN="$KEYKEEPER_TEST_TOKEN" KEYKEEPER_SANDBOX_AGENT_TOKEN="$KEYKEEPER_TEST_AGENT_TOKEN"
export KEYKEEPER_SANDBOX_ISSUER="$KEYKEEPER_TEST_ISSUER" KEYKEEPER_SANDBOX_AGENT_SUBJECT="$KEYKEEPER_TEST_AGENT_SUBJECT"
bao_pid='' web_pid=''
cleanup() {
  if [[ -n "$web_pid" ]]; then kill -- "-$web_pid" 2>/dev/null || true; wait "$web_pid" 2>/dev/null || true; fi
  if [[ -n "$bao_pid" ]]; then kill "$bao_pid" 2>/dev/null || true; wait "$bao_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT
"$bao" server -dev -dev-listen-address="127.0.0.1:$bao_port" -dev-root-token-id="$BAO_TOKEN" >"$artifacts/bao.log" 2>&1 & bao_pid=$!
ready=false
for _ in {1..100}; do
  kill -0 "$bao_pid" 2>/dev/null || { printf 'Disposable Bao exited early\n' >&2; exit 1; }
  if curl -fsS "$BAO_ADDR/v1/sys/health" >/dev/null 2>&1; then ready=true; break; fi
  sleep .2
done
[[ "$ready" == true ]] || { printf 'Disposable Bao did not start\n' >&2; exit 1; }
"$bao" secrets enable -path="$KEYKEEPER_BAO_MOUNT" -version=2 kv >"$artifacts/mount.log"
setsid bash -c 'cd "$1" && exec ./gradlew --offline run --no-daemon --args="serve --local-test"' _ "$root/keykeeper" >"$artifacts/keykeeper.log" 2>&1 & web_pid=$!
ready=false
for _ in {1..150}; do
  kill -0 "$web_pid" 2>/dev/null || { printf 'Keykeeper test process exited early\n' >&2; exit 1; }
  if curl -fsS "$KEYKEEPER_SANDBOX_URL/" >/dev/null 2>&1; then ready=true; break; fi
  sleep .2
done
[[ "$ready" == true ]] || { printf 'Keykeeper test server did not start\n' >&2; exit 1; }
(cd "$root/acceptance" && ./gradlew --offline sandboxWeb --no-daemon) >"$artifacts/playwright.log" 2>&1 || {
  printf 'Sandbox Playwright failed; inspect %s/playwright.log\n' "$artifacts" >&2
  exit 1
}
printf 'PASS: fake owner/agent share, read and revoke through browser with real disposable OpenBao. NOT production or 2/2. Logs: %s\n' "$artifacts"

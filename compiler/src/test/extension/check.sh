#!/bin/bash
# Compile the existing tests with one additional reviewed application. No product-tree edits.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp"/{compiler,graph,image,qualification,scripts,workplace}
cp scripts/derive_r9_mastodon_rendered_lua.py "$tmp/scripts/"
cp -a gradle gradlew gradle.properties settings.gradle.kts build.gradle.kts release "$tmp/"
cp -a compiler/src "$tmp/compiler/"
cp -a graph/resources "$tmp/graph/"
cp -a image/tests image/derive-guest-oci-inputs.py image/check-input-bindings.py image/check-payload.py image/check-databases.py image/postgres-clients.json "$tmp/image/"
cp -a qualification/journeys qualification/journey_core "$tmp/qualification/"
cp -a workplace/tests "$tmp/workplace/"
cd "$tmp"
ref=v3/daybook/r1
mkdir -p "graph/resources/fragments/$ref"
cp compiler/src/test/extension/fragment.yaml "graph/resources/fragments/$ref/"
cp compiler/src/test/extension/ExtensionTest.kt compiler/src/test/kotlin/net/datamancy/platform/
mkdir qualification/journeys/daybook
cp compiler/src/test/extension/web.cjs qualification/journeys/daybook/
cp compiler/src/test/extension/journey.json qualification/journeys/daybook/scoped.json
node --check qualification/journeys/daybook/web.cjs
python3 -IB - <<'PY'
import json
from pathlib import Path
catalog = Path('graph/resources/fragments/guest-auth-catalog.json')
entries = json.loads(catalog.read_bytes())
if 'v3/daybook/r1' in entries:
    raise SystemExit('extension already registered')
entries['v3/daybook/r1'] = dict(kind='gate', sso=dict(routes=['daybook']), gateV1=dict(daemon='daybook', port=8080))
catalog.write_text(json.dumps(entries))
# Independently pinned role and exact bootstrap SQL, never read back from compiler output.
policy = Path('image/postgres-clients.json')
records = json.loads(policy.read_bytes())
records.append(dict(database='daybook', clients=['daybook'], connection='libpq',
                    bootstrapSha256='bd19d16913e0285f32758a59b8b9692a73d080b7616a5ddf0d17a1c40f12821d'))
policy.write_text(json.dumps(records))
# The test-only journey is scoped, not an addition to the reviewed integrated release.
import sys
core = Path('qualification/journey_core')
endpoints = core/'endpoints.json'
names = json.loads(endpoints.read_bytes())
names['nativeZone'].append('app-daybook')
endpoints.write_text(json.dumps(names))
sys.path.insert(0, str(core.resolve()))
from journey_registry import validate, read, required_cases, JOURNEYS, host
validate('daybook', read(JOURNEYS/'daybook/scoped.json'), entries['v3/daybook/r1'])
if host('app-daybook', 'disposable') != 'app-daybook.p0.home.arpa' or ('daybook', 'web') in required_cases():
    raise SystemExit('scoped route or integrated cohort drift')
bindings = Path('compiler/src/main/kotlin/net/datamancy/platform/GuestApplications.kt')
source = bindings.read_text()
marker = '    linkedMapOf(\n'
if source.count(marker) != 1:
    raise SystemExit('database registration point changed')
bindings.write_text(source.replace(marker, marker + '''        "v3/daybook/r1" to GuestDatabaseRequest("daybook", setOf("daybook"), environment = "daybook-db.env") { _ ->
            add("daybook-db.env", connection)
        },
'''))
PY
./gradlew --offline --no-daemon --max-workers=2 -Pkotlin.compiler.execution.strategy=in-process test \
    --tests '*ExtensionTest' --tests '*GuestBundleTest' --tests '*GuestAuthGraphTest' "$@"

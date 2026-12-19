# Automated test discovery audit

> Historical, before host-controller removal. See [the check registry](checks.md) for current commands. Do not use the counts, paths or proposed contract below as today's baseline.

Baseline: `e5c656c0516767fafa3e94a4428a55f4688e9296`. The checkout was changing during the investigation. Source counts below use a Git archive of that commit, not the moving worktree. Execution samples used private copies, not an installed system. No privileged, VM, external-network or retained-rig suite was run. This is not an image qualification or a code coverage percentage.

**Recommendation:** start with an inventory and a strict guest check. Adding a single command around today's runners would still report unchecked work as passing.

## What the runners actually see

### Python

Counted direct `test*` methods (including async methods) on `unittest.TestCase` and `IsolatedAsyncioTestCase` classes using Python's AST, without importing candidates. Counted regular source files once. `scripts/test_openbao_principal_examples.py` is a symlink to six tests in `graph/components/openbao/test_principals.py`, not another suite.

| Source | Files | Methods | Methods in hyphenated files |
| --- | ---: | ---: | ---: |
| `image/` | 16 | 140 | 77 |
| `graph/` | 3 | 17 | 9 |
| `workplace/` | 24 | 96 | 0 |
| `qualification/` (historical baseline) | 99 | 620 | 0 |
| `scripts/` | 59 | 358 | 0 |
| `src/test/resources/actors/` | 2 | 15 | 0 |
| **Declared, not necessarily runnable offline** | **203** | **1,246** | **86** |

On Python 3.13.5, `python3 -IB -m unittest discover -s DIR` found **zero** at each of `.`, `image`, `qualification` and `workplace` (exit 5). Discovery does not descend through these non-package directories. At `image/tests`, even `-p 'test-*.py'` found zero: the loader rejects invalid module names before applying the pattern. Renaming files alone would not fix recursion.

| Explicit image selection | Files | Passed | Skipped |
| --- | ---: | ---: | ---: |
| Discovery at `image/domain` | 4 | 49 | 0 |
| Discovery at `image/tests` | 2 | 14 | 0 |
| Eight scripts under `image/tests` listed below | 8 | 54 | 2 |
| `image/test-cold-site.py` | 1 | 8 | 0 |
| `image/test-commission-ovmf.py --self-test` | 1 | 13 | 0 |
| **Total** | **16** | **138** | **2** |

The last three rows confirm **10 files, 77 methods: 75 passed and 2 skipped**. The two skipped [archive checks](../image/tests/test-guest-oci-inputs.py#L232) require selected Mastodon, Valkey and ERPNext archives via `P0_GUEST_OCI_TEST_DIR`. The suite exited zero without them. The other nine hyphenated methods are in [Timescale's offline suite](../graph/components/p0-postgres-timescale/r1/test-offline.py); all nine passed separately.

To reproduce the image sample as a non-root user, use a private, empty disk-backed `TMPDIR`, disposable `HOME`, Bash, OpenSSL, age/age-keygen, zstd and ext4 tools including `/usr/sbin` on `PATH`. Keep the OCI variable unset for this sample. These commands illustrate discovery, **not** a skip-enforcing gate:

```bash
set -eu
umask 077
unset P0_GUEST_OCI_TEST_DIR
python3 -IB -m unittest discover -s image/domain
python3 -IB -m unittest discover -s image/tests
for name in check-guest-executables guest-oci-inputs qbt-notice qualify-observability \
            resolve-upstream-candidates rtc-private-media site-recovery-provision virtio-mem; do
    python3 -IB "image/tests/test-$name.py"
done
python3 -IB image/test-cold-site.py
python3 -EB image/test-commission-ovmf.py --self-test
```

Do not execute `test*` globs. Another 48 regular `test*.py` files have no such methods. These include [standalone PostgreSQL 17 controls](../image/tests/test-postgres-policy.py), [bundle checks](../image/tests/test-operator-projection.py), VM launchers and [one-shot host operations](../scripts/test_forgejo_pg_migration_native.py). Even the [commissioning entry point](../image/test-commission-ovmf.py#L681) switches from self-tests to the VM path based on arguments. Classify **commands**, not filenames.

### JVM and other runners

- **Gradle/JUnit:** With Java 21 and cached dependencies, `./gradlew --offline :test --test-dry-run` produced XML for **1,450** cases in **343** classes. This is discovery only. `:compiler:test` and `:contracts:test` were `NO-SOURCE`; compiler and graph tests live in the root suite. The [root build](../build.gradle.kts) separately assigns 25 source tests to archived inputs, 3 to retained-rig diagnostics and 35 to real integration. The [independent Gradle build](../qualification/build.gradle.kts) is not part of root `check`; `(cd qualification && ./gradlew --offline check)` actually ran and passed **116** cases. JVM checks used a frozen worktree copy with the same build files and Kotlin sources as the baseline. An initial offline compile could not resolve `kotlin-test:2.2.20`; a retry succeeded without fetching dependencies. Report resolution errors separately from test failures.
- **Node 24:** 17 files import `node:test`, including three `scripts/huly-*-unit.cjs` files and [browser contracts](../qualification/journey_core/browser-contracts.cjs) outside `test-*`. Five more `test*` scripts use standalone assertions. With the pinned local Playwright dependency, 16 framework files reported **87 passes, 1 skip**; [OAuth return](../workplace/tests/test-oauth-return.cjs) requires explicit loopback opt-in. Browser contracts were not launched. Three standalone `qualification/full_stack` scripts exited zero; those are script outcomes, not assertion counts.
- **Go:** 12 `Test*` functions in eight files. The four independent `image/guest` programs need separate source/test pairs (5 top-level passes; 10 nested subtests under one of them). The qBittorrent and SOGo modules rejected local Go 1.24.4; cached 1.25.12 passed all 6 with `GOTOOLCHAIN=local GOPROXY=off`. The [DoneTick test](../graph/components/donetick/oci/derive-circle.py#L81) needs the pinned upstream source tree; not run.
- **Other controls:** 17 `test*.sh` scripts range from local doubles to fakeroot, namespaces, compiled bundles and OVMF. `image/tests/test-guest-ready.sh` passed. The [PHP control](../image/tests/test-importer-job.php) needs CLI + `pcntl` and private scratch; PHP was absent. [Jellyfin C# checks](../graph/components/jellyfin/oci/sso/build-plugin.py#L102) run inside a pinned offline build. File counts are not a complete list of behaviors.

## What a green summary can hide

1. **Early returns.** At least ten root `@Test` methods can return before their main check for missing environment or artifacts. In a focused run without opt-ins, JUnit recorded [Forgejo archive verification](../src/test/kotlin/net/datamancy/platform/ForgejoCiArchiveSourceTest.kt#L13) and the [first Planka graph test](../src/test/kotlin/net/datamancy/platform/PendingPlankaR10GraphTest.kt#L7) as passes with zero skips. Move these checks to explicit fixture profiles or use reported assumptions. Keep the [root discovery guard](../src/test/kotlin/net/datamancy/platform/TestDiscoveryContractTest.kt) and [acceptance guard](../qualification/src/test/kotlin/net/datamancy/acceptance/CompletionRequirementsTest.kt#L122); neither detects this failure mode.
2. **Module skips.** Workplace's [Matrix module](../workplace/tests/test_messaging.py) reported one skip for six methods, while `test_actor.py` failed import. Track module failures separately from method outcomes.
3. **Nested checks.** All 22 Huly Node tests passed, but [the Python wrapper](../scripts/test_huly_bootstrap.py#L15) failed: 84.40% line coverage against a 90% floor. Preserve the gate and count the child tests once. Similar overlap exists in `scripts/check-*-unit-coverage.py`.
4. **Existing failures.** [Jellyfin's sealing test](../graph/components/jellyfin/oci/sso/tests/test_seal.py#L15) expects an unsealed compiler marker; the [compiler already contains pins](../compiler/compat/kotlin/net/datamancy/platform/CanonicalGuestCompiler.kt#L222). Use a pre-seal fixture and verify refusal of an already sealed source; do not loosen the guard. [Shipped Python syntax](../scripts/test_shipped_python_syntax.py) saw zero files against a floor of 280 because it looks for sibling `platform/` and `acceptance/` trees. Review its intended file set against the current layout before changing the floor.

## Proposed review contract (not implemented)

1. **Inventory first.** `./check list --json` should compare a side-effect-free source scan with a reviewed manifest. Record stable case IDs (path plus class/method, or native runner ID), owning area, exact argv, cwd, prerequisites, effects, fixture policy and expected IDs/counts. List unclassified files, duplicates, removals and exclusions. Never run new files automatically or refresh a baseline during a normal check. Replacing one test with another must produce a diff even if the count is unchanged.
2. **Separate area from environment.** `compiler`, `graph`, `guest`, `workplace` and `qualification` select offline checks by area. Preserve the entire root suite, including compatibility tests outside these areas. `offline` is the fast fixture-free selection; `all-offline` is the deduplicated union including local tools and declared artifacts, with missing inputs reported as blocked. Require separate opt-in for namespaces, privileged operations, retained-host state, VMs and external networking. Enforce network isolation outside the runner: Gradle `--offline` only controls dependency resolution. No downloads, automatic escalation or fallback to live targets. Use fresh processes for Python groups: `test_delivery` and `test_principals` each occur in two directories.
3. **Reconcile the run.** Start with the 140 guest-image methods, then extend by area. Collect fresh JUnit XML, Python case events, Node TAP, Go JSON and explicit script results. Record revision/dirty digest, tool versions, selected/collected/executed IDs, pass/failure/error/skip/blocked reasons and independent coverage gates. Fail on unexpected skips, missing dependencies, zero collection, missing reports, mismatched IDs or failed gates. Show out-of-scope work separately. Test the runner by removing a case, injecting an import failure, withholding an archive and supplying a stale report.
4. **Keep evidence distinct.** For review, show declared, actually exercised and unobserved behavior separately. [Guest case inventory](../qualification/scripts/guest-case-inventory.py) reported 34 of 36 products matched and 21 variants declaring both phases with files present. These are declarations, not service passes. Neither unit counts nor line coverage substitute for [journey witnesses](../qualification/journey_core/README.md) or VM qualification.

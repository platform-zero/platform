# Automated checks

Run from this Git checkout as a non-root user. `./check` is a Python standard-library runner. Use Python 3.13 with PyYAML, Java 21 with cached Gradle 8.14.3 and project dependencies, Node 24 with the local `qualification/journeys/seafile` lockfile dependencies, Go, and Debian build tools. No command provisions dependencies, runs `sudo`, launches a guest or requests a live qualification.

```sh
./check list --json             # reviewed cases, commands, working directories and exclusions
./check doctor                  # preflight the entire offline matrix; does not execute suites
./check offline                 # default local checks, no external fixtures
./check compiler                # root JVM check, actors and scoped extension build
./check graph                   # component checks and standalone SSO Go modules
./check guest                   # image and supporting scripts, including artifact-backed checks
./check workplace
./check qualification           # separate JVM build and offline contracts, not a service score
./check registry                # runner regression tests
./check all-offline --json > /tmp/my-private-directory/check.json
```

Create a private output directory first, outside the checkout. `doctor` means dependency diagnostics, not a running product service. It checks declared prerequisites (including the exact cached wrapper distributions), not the contents of every Gradle cache or artifact. A `ready` result is not a pass. Use `-v` to send the end of failed commands' output to stderr in a private terminal. Do not publish raw logs.

## Scope and evidence

- `offline` selects only the `offline` lane. It includes both Gradle builds. `all-offline` adds `extended` checks: extra SDKs, local databases, build tools and explicit artifacts. Area commands select **both** lanes within that area, so an area can be blocked even after `offline` passes. The compiler JVM suite also tests graph planning; running the union does not repeat that suite for each area.
- Namespace, container, upstream-build, VM, privileged and external-network entries are **inventory only**. See [VM](../image/README.md), [Workplace](../workplace/README.md) and [qualification](../qualification/README.md) for separate prerequisites and authorization. In particular, importing the commissioning unittest class is not the boot CLI. The inventory covers test sources and selected operational entry points, not every production command or possible journey.
- Offline means reviewed local commands, not a security sandbox. Some tests use loopback, sockets, temporary certificates, local disk images or fakeroot. Run reviewed sources in a disposable network-isolated builder for enforced isolation. Provide private disk-backed scratch with `CHECK_TMPDIR` (default `/var/tmp`); keep paths short for Unix sockets. Each command gets its own temporary home and scratch, except that tools use local build caches. Avoid concurrent builds of the same checkout.
- A successful run requires **every selected suite** to execute with exactly its expected IDs, no skips or failures, and exit zero. Missing tools, import failures, stale or missing reports, extra/duplicate/missing cases, coverage gate failures and timeouts return nonzero. Other selected suites still run after one fails. Inventory drift prevents dispatch.
- JSON records the commit, dirty flag, digest of runner and registered test sources (not the entire product), selected suites, expected IDs, observed IDs where available, exit status, duration, missing requirements and exclusions. `summary.suites` counts suite statuses. `summary.passed` credits only complete passing suites. One shell/PHP/standalone JS script counts as one control; Go counts top-level tests; Python counts methods, not subtests. The Huly Python wrapper checks the coverage floor independently of the Node case results. The extension build's extra controls are reported separately. These counts are neither a line coverage percentage nor VM evidence.

## Additional inputs

No downloads are attempted to make a blocked check pass. Use a prepared virtual environment on `PATH` for `py:` imports (`-I` excludes user site packages). `CHECK_GO` selects a local Go executable; the two SSO modules require Go 1.25+ and a populated module cache. Set `GRADLE_USER_HOME` and `JAVA_HOME` as needed. The PHP job test needs CLI and `pcntl`. The PostgreSQL policy control needs the PostgreSQL 17 binaries on `PATH`. The Valkey controls need server and CLI. `./check doctor --json` gives the per-suite requirements.

Supply absolute paths to disposable, reviewed **local** inputs only. Withholding a fixture blocks its checks rather than selecting a different fixture or skipping the whole file.

| Requirement | Environment | Input |
| --- | --- | --- |
| `fixture:OCI` | `P0_GUEST_OCI_TEST_DIR` | Selected archive set for `image/tests/test-guest-oci-inputs.py` |
| `fixture:PAIR` | `CHECK_PAIR` | Compiled canonical pair bundle for offline layout/reproducibility |
| `fixture:GRAFANA` | `CHECK_GRAFANA` | Bundle with the fresh Grafana environment template |
| `fixture:FULL` | `CHECK_FULL` | Compiled full SSO bundle for database, commissioning, PKI and operator checks |
| `fixture:EXPORT` | `CHECK_EXPORT` | Corresponding separate owner projection; see [domain builds](../image/domain/README.md) |

## Reviewing changes

[`checks/catalog.py`](../checks/catalog.py) owns policy. Discovery reads tracked and nonignored untracked files using Git and parses source without importing tests. It counts the OpenBao symlink once. Python groups run in fresh processes with explicit module paths and method selections. There is no automatic `test*` execution. JUnit XML goes to a fresh directory per invocation; Node reports TAP and Go reports JSON.

1. Inspect `./check list` and the source diff. Classify new commands, capabilities and dependencies first. Declare manual entries explicitly. Review Kotlin class/file naming and Python method discovery; unfamiliar patterns need adapters, not lower floors.
2. `./check inventory > /tmp/my-private-directory/cases.json` produces a **candidate**, never an automatic baseline update. Diff it against [`checks/cases.json`](../checks/cases.json). Review additions, replacements, deletions and moves by identity. Preserve byte-sensitive fixtures. Update the checked file only after review. For Node, review the actual named TAP subtests in [`checks/node.json`](../checks/node.json) as well: one source loop can generate many cases. Do not execute inventory-only files to regenerate lists.
3. Run `./check registry`, the affected areas and `./check offline`. Report blocked extended work separately, with `all-offline` results. Retain the revision and source diff alongside the JSON when reviewing a dirty tree.

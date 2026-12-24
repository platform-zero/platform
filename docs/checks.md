# Automated checks

Run from this Git checkout as a non-root user. `./check` is a Python standard-library runner. Use Python 3.13 with PyYAML, Java 21 with cached Gradle 8.14.3 and project dependencies, Node 24 with the local `qualification/journeys/seafile` lockfile dependencies, Go, and Debian build tools. No command provisions dependencies, runs `sudo`, launches a guest or requests a live qualification.

```sh
./check list --json             # reviewed cases, commands, working directories and exclusions
./check doctor                  # preflight the entire offline matrix; does not execute suites
./check static                  # blocking source checks only; --json for private findings
./check offline                 # default local checks including static, no external fixtures
./check compiler                # root JVM check, actors and scoped extension build
./check graph                   # component checks and standalone SSO Go modules
./check guest                   # image and supporting scripts, including artifact-backed checks
./check workplace
./check qualification           # separate JVM build and offline contracts, not a service score
./check registry                # runner regression tests
./check runtime                 # 14 isolated runtime cases, see image opt-in below
./check all-offline --json > /tmp/my-private-directory/check.json
```

Create a private output directory first, outside the checkout. `doctor` means dependency diagnostics, not a running product service. It checks declared prerequisites (including the exact cached wrapper distributions), not the contents of every Gradle cache or artifact. A `ready` result is not a pass. Use `-v` to send the end of failed commands' output to stderr in a private terminal. Do not publish raw logs.

## Blocking static analysis

`./check static --json` collects all selected checks, even after a finding or unavailable tool. Redirect stdout to a private file **outside** the checkout and retain the exit status. Only a complete, clean run exits zero. Both `offline` and `all-offline` require this same gate as one suite. Its nested `static` document includes individual check statuses, input counts and diagnostics; `doctor` checks tool presence, not results. No automatic fixes, formatting or finding baseline. A hit is a review item, not a confirmed defect.

The gate takes a private copy of tracked and nonignored new regular files, omitting deleted files and symlink aliases. `sourceSha256` hashes sorted names and file contents, not a Git commit or release identity. Use a stable reviewed checkout and disk-backed `CHECK_TMPDIR` outside the tree. Gradle executes build logic in this copy using the prepared cache. The runner is not a sandbox. Reports are private: Gitleaks results retain only path, line and rule, but other tools may quote source.

Prepare these tools on `PATH` separately (reference versions for the initial collection):

- Ruff 0.17.7, ShellCheck 0.10.0, yamllint 1.38.0. Python and shell discovery includes extensionless launchers. The selected rules in `checks/static_analysis.py` focus on errors, not style. JSON rejects duplicate keys and nonstandard numeric constants.
- ESLint 9.39.5 with Node 24, TypeScript 5.9.3 and PHP 8.4 (multi-file lint requires 8.3+). JS uses explicit rules without project plugins. TypeScript and PHP are syntax checks, not application type checking.
- Go 1.25+ (`CHECK_GO` may select a local `go`), cached modules and Staticcheck 0.6.1. Vet and `SA*` run on both standalone SSO modules and five guest command/test pairs; DoneTick requires its separate upstream build.
- Java 21 and both cached Gradle builds: compile main and test Kotlin, rejecting warnings. No guest build or scoped extension fixture. Gitleaks 8.30.1 checks the source copy, not Git history.

The gate checks source files, not all generated programs, app dependencies or secrets in deployed artifacts. It does not replace graph tests, bundle checks or runtime evidence.

### CA migration: secret scanner review

The 27 pre-existing generic-key findings reviewed during migration fall into these groups. These are source-level dispositions, not scanner exemptions or a passing gate:

- 19 SHA-256 values: four Jellyfin assembly pins, two ERPNext sources, eight canonical r9/r10 template pins, two domain auth-plan pins, two derived inputs and the Valkey test fixture.
- Two checks of the same disposable Wiki.js feature flag and one hexadecimal validation alphabet in the DoneTick patch.
- Five non-credential identifiers: the worker media package name, a historical direct-host documentation reference, the Kopia test device label, the Valkey image reference and a fixed identity-provider UUID in the Seafile observer.

Recheck the locations and classifications on every changed source tree. Do not hide findings by changing frozen package inputs, rewriting historical evidence or excluding paths. The raw redacted scan remains authoritative for gate status.

## Scope and evidence

Use [`./check matrix`](evidence-matrix.md) to compare product and Workplace requirements with available evidence. This reads plans and the registry without executing checks or booting a VM.

- `offline` selects only the `offline` lane. It includes both Gradle builds. `all-offline` adds `extended` checks: extra SDKs, local databases, build tools and explicit artifacts. Area commands select **both** lanes within that area, so an area can be blocked even after `offline` passes. The compiler JVM suite also tests graph planning; running the union does not repeat that suite for each area.
- Standalone namespace, container, upstream-build, VM, privileged and external-network scripts remain **inventory only**. Only the reviewed `extended` cases with a `runtime` binding can trigger the networkless boots described below. See [VM](../image/README.md), [Workplace](../workplace/README.md) and [qualification](../qualification/README.md) for separate prerequisites and authorization. In particular, importing the commissioning unittest class is not the boot CLI. The inventory covers test sources and selected operational entry points, not every production command or possible journey.
- Offline means reviewed local commands, not a security sandbox. Some tests use loopback, sockets, temporary certificates, local disk images or fakeroot. Run reviewed sources in a disposable network-isolated builder for enforced isolation. Provide private disk-backed scratch with `CHECK_TMPDIR` (default `/var/tmp`); keep paths short for Unix sockets. Each command gets its own temporary home and scratch, except that tools use local build caches. Avoid concurrent builds of the same checkout.
- A successful run requires **every selected suite** to execute with exactly its expected IDs, no skips or failures, and exit zero. Missing tools, import failures, stale or missing reports, extra/duplicate/missing cases, coverage gate failures and timeouts return nonzero. Other selected suites still run after one fails. Inventory drift prevents dispatch.
- JSON records the commit, dirty flag, digest of runner and registered test sources (not the entire product), selected suites, expected IDs, observed IDs where available, exit status, duration, missing requirements and exclusions. `summary.suites` counts suite statuses. `summary.passed` credits only complete passing suites. One shell/PHP/standalone JS script counts as one control; Go counts top-level tests; Python counts methods, not subtests. The Huly Python wrapper checks the coverage floor independently of the Node case results. The extension build's extra controls are reported separately. These counts are neither line coverage nor full-stack qualification.

## Additional inputs

No downloads are attempted to make a blocked check pass. Use a prepared virtual environment on `PATH` for `py:` imports (`-I` excludes user site packages). `CHECK_GO` selects a local Go executable; the two SSO modules require Go 1.25+ and a populated module cache. Set `GRADLE_USER_HOME` and `JAVA_HOME` as needed. `./check doctor --json` gives the per-suite requirements.

### Runtime checks on disposable sites

Supply **trusted standalone build outputs** and their independently recorded SHA-256s. These settings opt in to fresh boots for `runtime`, `all-offline` and the relevant area selectors. `offline` never boots a VM. `doctor` checks the pins and standalone image format without booting. Missing inputs block their cases; there is no host fallback. Never supply a writable site disk.

```sh
export CHECK_SERVICES_IMAGE=/absolute/path/to/services.qcow2
export CHECK_SERVICES_SHA256="$services_build_sha256"
export CHECK_WORKPLACE_IMAGE=/absolute/path/to/workplace.qcow2
export CHECK_WORKPLACE_SHA256="$workplace_build_sha256"
./check runtime --json
```

Use the full SSO Services image and the Workplace image built with the base lane. The host needs KVM, x86-64 QEMU, OVMF and e2fsprogs. The existing `age` and `age-keygen` test tools on `PATH` are included in the disposable payload for the synthetic recovery test. No live identity or account files are used.

The runner boots each selected image once, read-only, without a NIC, with new firmware variables, a fresh scratch disk and a hash-checked read-only test payload. Services holds normal site preparation and resolves the PostgreSQL, Valkey and Firefly importer archives by installed unit image IDs. The PostgreSQL policy check uses the installed templates and units, not `CHECK_FULL`. Database test drivers use the guest's Python; the database binaries and PHP come from the selected archives. Workplace uses its own base OCI for Matrix, Olm, media and organizer checks. Containers are unprivileged, networkless and disposable. Nothing is installed in shipping images.

The host verifies each receipt against the case list and requires clean unmount, shutdown and filesystem checks. JSON includes the root, payload and OCI identifiers. Guest durations cover the suite and any first import, not VM boot. These checks are not commissioning, recovery qualification or browser journeys.

The full-stack commissioning test creates a temporary qBittorrent 5.3.1 acknowledgement and checks refusal without it. It neither reads nor records an operator decision for real sites.

Supply absolute paths to disposable, reviewed **local** inputs only. Withholding a fixture blocks its checks rather than selecting a different fixture or skipping the whole file.

| Requirement | Environment | Input |
| --- | --- | --- |
| `fixture:OCI` | `P0_GUEST_OCI_TEST_DIR` | Selected archive set for `image/tests/test-guest-oci-inputs.py` |
| `fixture:PAIR` | `CHECK_PAIR` | Compiled canonical pair bundle for offline layout/reproducibility |
| `fixture:FULL` | `CHECK_FULL` | Compiled full SSO bundle for commissioning, PKI and operator checks |
| `fixture:EXPORT` | `CHECK_EXPORT` | Corresponding separate owner projection; see [domain builds](../image/domain/README.md) |

## Reviewing changes

[`checks/catalog.py`](../checks/catalog.py) owns policy. Discovery reads tracked and nonignored untracked files using Git and parses source without importing tests. It counts the OpenBao symlink once. Python groups run in fresh processes with explicit module paths and method selections. There is no automatic `test*` execution. JUnit XML goes to a fresh directory per invocation; Node reports TAP and Go reports JSON.

1. Inspect `./check list` and the source diff. Classify new commands, capabilities and dependencies first. Declare manual entries explicitly. Review Kotlin class/file naming and Python method discovery; unfamiliar patterns need adapters, not lower floors.
2. `./check inventory > /tmp/my-private-directory/cases.json` produces a **candidate**, never an automatic baseline update. Diff it against [`checks/cases.json`](../checks/cases.json). Review additions, replacements, deletions and moves by identity. Preserve byte-sensitive fixtures. Update the checked file only after review. For Node, review the actual named TAP subtests in [`checks/node.json`](../checks/node.json) as well: one source loop can generate many cases. Do not execute inventory-only files to regenerate lists.
3. Run `./check registry`, the affected areas and `./check offline`. Report blocked extended work separately, with `all-offline` results. Retain the revision and source diff alongside the JSON when reviewing a dirty tree.

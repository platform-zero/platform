# Qualification

Seafile has a [browser-only Playwright journey](journeys/seafile/README.md) and a [paired Playwright / stock SeaDroid journey](journeys/seafile/ANDROID.md). Both run against freshly commissioned scoped VMs, independently of the native manifest. Neither approves a release. See the [service outline](docs/user-journey-suite-outline.md) and [pilot plan](docs/seafile-pilot-plan.md) for scope.

## Native checks

Run `python3 qualification/scripts/guest-case-inventory.py` from the repository root to compare the full VM selection with `cases/manifest.json` (add `--json` for case details). It checks declared phases and referenced files, not running services. Missing phases do not count as passes. The native runner does not grant client containers a KVM device.

Run `./gradlew --offline check` from `qualification/` with Java 21 and cached Gradle dependencies for offline unit and contract checks. These do not qualify an image or grant release approval. Use disposable test inputs, keep credentials outside Git, and see the [VM guide](../image/README.md) for build and boot checks and [cold recovery](../image/cold-recovery.md) for site disks.

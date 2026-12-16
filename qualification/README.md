# Qualification

[Same-host cold integrity](integrity/README.md) covers disposable paired storage, isolated return, interrupted migration and rollback. It is separate from application scores, release qualification and production deployment.

Seafile has a [browser-only Playwright journey](journeys/seafile/README.md) and a [paired Playwright / stock SeaDroid journey](journeys/seafile/ANDROID.md). Both run against freshly commissioned scoped VMs, independently of the native manifest. Neither approves a release. See the [service outline](docs/user-journey-suite-outline.md) and [pilot plan](docs/seafile-pilot-plan.md) for scope.

Use the [DRY journey registry](journey_core/README.md) to plan scoped, integrated or diagnostic cases offline. The [DoneTick / Prometheus Web pilot](journey_poc/README.md) runs two reads after one disposable setup. Live execution is disabled. The [DRY journey audit](docs/dry-journey-audit.md) records the original assessment; the [rollout plan](docs/dry-journey-rollout.md) explains the coverage and focused-check policy.

## Native checks

Run `python3 qualification/scripts/guest-case-inventory.py` from the repository root to compare the full VM selection with `cases/manifest.json` (add `--json` for case details). It checks declared phases and referenced files, not running services. Missing phases do not count as passes. The native runner does not grant client containers a KVM device.

Run `./gradlew --offline check` from `qualification/` with Java 21 and cached Gradle dependencies for offline unit and contract checks. These do not qualify an image or grant release approval. Use disposable test inputs, keep credentials outside Git, and see the [VM guide](../image/README.md) for build and boot checks and [cold recovery](../image/cold-recovery.md) for site disks.

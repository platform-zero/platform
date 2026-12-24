# Qualification

[Continuous Assurance](../docs/continuous-assurance.md) runs selected application and provider procedures inside Services. For native journeys, use the [Workplace group commands](../workplace/README.md#native-worklane-integration). `workplace.private` omits only upstream search, with an explicit exclusion; `workplace.integrated` requires prior external-access approval. Neither is the Services client plan `integrated`. A scoped run, a host-side diagnostic or a healthy dependency cannot complete a missing group case.

[Same-host cold integrity](integrity/README.md) covers disposable paired storage, isolated return, interrupted migration and rollback. It is separate from application scores, release qualification and production deployment.

Seafile has a [browser-only Playwright journey](journeys/seafile/README.md) and a [paired Playwright / stock SeaDroid journey](journeys/seafile/ANDROID.md). Both run against freshly commissioned scoped VMs, independently of the native manifest. Neither approves a release. See the [service outline](docs/user-journey-suite-outline.md) and [pilot plan](docs/seafile-pilot-plan.md) for scope.

Use the [DRY journey registry](journey_core/README.md) to plan scoped, integrated or diagnostic cases offline. The [DoneTick / Prometheus Web pilot](journey_core/repeat.md) runs two reads after one disposable setup. The pilot's `live-repeat` profile is disabled; installed CA checks have separate enrollment and authorization rules. The [DRY journey audit](docs/dry-journey-audit.md) records the original assessment; the [rollout plan](docs/dry-journey-rollout.md) explains the coverage and focused-check policy.

The [writable Services development checkpoint](rwfs/README.md) records the host-side regression experiments and how to verify their source independently of VM results.

## VM coverage

Run `python3 qualification/scripts/guest-case-inventory.py` from the repository root to join the canonical selection to the integrated SSO journey plan (add `--json` for driver hashes). This lists client journeys and separate provider contracts, not successful executions or restore coverage. Use [the full-stack runner](full_stack/README.md) for live diagnostics and [integrity](integrity/README.md) for paired cold storage evidence.

The host controller, native execution adapters, portable trials and activation commands have been removed. The Kotlin requirements export and receipt checks are offline policy tools only. Historical headless assertions do not grant credit to a VM journey.

Run `./gradlew --offline check` from `qualification/` with Java 21 and cached Gradle dependencies for offline unit and contract checks. These do not qualify an image or grant release approval. Use disposable test inputs, keep credentials outside Git, and see the [VM guide](../image/README.md) for build and boot checks and [cold recovery](../image/cold-recovery.md) for site disks.

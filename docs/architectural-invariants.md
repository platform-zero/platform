# Platform Zero architectural invariants for review

These are the default review criteria for the Debian VM, not a claim that every path implements them. Cite the changed line, rule ID, affected profile and a concrete input or failure that changes the outcome. Missing evidence alone is not a runtime failure.

| ID | Rule | What to check |
|---|---|---|
| P0-01 | Registration is not selection. | Adding a scoped [catalog entry](../graph/resources/fragments/guest-auth-catalog.json) must leave the [release](../release/p0-canonical-full.json) unchanged. Preserve schema 1 explicit selections and schema 2 roots, including the [full SSO cohort](../compiler/src/main/kotlin/net/datamancy/platform/GuestAuthGraph.kt). |
| P0-02 | Selection is not authorization. | An available route, image or template is not consent, membership or a public exposure grant. Check [commissioning](../image/guest/site-commission.sh), the actual principal and a denied actor. |
| P0-03 | Provider dependencies do not enable user journeys. | Compare [journeys and route labels](../compiler/src/test/kotlin/net/datamancy/platform/GuestAuthGraphTest.kt) separately from fragments. Grafana requires Prometheus without granting its UI. Explicit parents and shared issuer routes are different. |
| P0-04 | Returning and restored sites must never silently become fresh installations. | [Classify before creation](../image/guest/site-identity.sh). Missing identity with surviving custody, data or journal is a recovery error. Check [identity loss](../image/tests/test-site-identity.sh), reboot and whole-site restore. |
| P0-05 | Never silently regenerate missing authoritative state. | Refuse missing original keys, claims, required volume roots or initializer plans. Distinguish [authoritative inputs](../image/guest/README.md) from replaceable caches, verified legacy UUID pinning and retired bootstrap inputs. |
| P0-06 | Never automatically replay an uncertain write. | Lose the response after a possible commit. Reconcile read-only; do not resubmit, switch clients or clear [initializer receipts](../image/guest/initializer.sh). [Polling a read is not repeating a tap](../qualification/full_stack/test_companion_welcome.py). |
| P0-07 | A build proves neither startup nor recovery. | Trace the compiler output through [installed units and drop-ins](../image/build-debian13.sh). Require observations on the identified image and site for boot, persistence and [cold recovery](../image/cold-recovery.md) claims. |
| P0-08 | Process health is not application correctness. | Readiness cannot satisfy login, action, independent readback or denial. Compare [projected witnesses](../qualification/journey_core/plan.py) for each mode and client with what the driver actually requires for success. |
| P0-09 | Diagnostics cannot be promoted to qualification. | Do not pool partial runs. The [full SSO series](../qualification/full_stack/pair.py) requires every case on ten consecutive distinct fresh sites, one image and runner pin, and clean stops. Even that is not [deployment approval](../image/domain/release_receipt.py). |
| P0-10 | Normal operation must survive loss of qualification infrastructure. | Trace boot and requests without runners, disposable actors, observers or models. The [build-time packer](../image/build-profile.sh) is not a live dependency. Do not remove admission checks. |
| P0-11 | An application can request privileges, not approve them. | Compare [capabilities and mounts](../compiler/src/main/kotlin/net/datamancy/platform/GuestDeployment.kt), [peers](../compiler/src/main/kotlin/net/datamancy/platform/GuestNetworks.kt), credential readers and database roles with independent policy. Keep secrets out of releases and review evidence. |
| P0-12 | Unknown, unhealthy and healthy are distinct per signal and time. | Distinguish a failed unit from an unobserved unit. Stale or absent telemetry cannot prove either success or outage. Preserve coverage and sample age. |

## Default OpenCodeReview rules

[Project rules](../.opencodereview/rule.json) embed the twelve summaries so even a review without background receives them. OCR uses the first matching rule. We replace its JSON/YAML rules (which ignore values in v1.14.13), retain language checks for code and explicitly include tests, systemd files and the check launcher. This config does not start reviews or enable uploads.

Compare both revisions of the selected `graph/resources/fragments/<ref>/fragment.yaml`, auth projection and effective bindings. Read `qualification/journeys/<app>/journey.json` with the driver, effects, roles, witnesses and denial tests. For infrastructure, use [provider contracts](../qualification/journey_core/providers.json) without awarding client credit. Shared changes can affect unchanged clients. Do not derive expectations solely from the implementation under review.

From a trusted checkout, preview a workspace diff with two actual contract projections (Bash, `jq`, Python with PyYAML). Replace the profiles and behavior as appropriate. These commands do not call a model:

```bash
set -euo pipefail
bg=$(mktemp); trap 'rm -f -- "$bg"' EXIT
for mode in small-direct integrated-sso; do
    python3 -IB qualification/journey_core/plan.py "$mode" donetick.complete-task |
        jq -ce '.profile as $profile | .selected[] | {$profile, id, client, entry, roles, roster,
            route, requiredHosts, effects, witnesses, driver, contractSha256, driverSha256}' >> "$bg"
done
ocr delegate preview --format json --background-file "$bg"
ocr delegate rule --format json qualification/journeys/donetick/{journey.json,web.cjs}
```

Supply both `preview.background` and the resolved groups to the reviewer; `delegate rule` alone does not emit background. Inspect exclusions. Split large reviews rather than dropping witnesses. Never attach site data or credentials. For untrusted changes, use a trusted baseline copy of the rules (`--rule`), review policy changes independently and do not execute proposed code to generate context.

Edit the table or [rule generator](../checks/ocr_rules.py), run `python3 -IB checks/ocr_rules.py` to regenerate, then `./check registry`. OCR is not a release gate or a substitute for [automated checks](checks.md).

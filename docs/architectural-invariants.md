# Platform Zero architectural invariants for review

**Proposal for the Debian VM path.** These are review criteria, not assertions that every path enforces them. For a finding, identify the changed line, rule ID, affected profile and a concrete input or failure that changes the outcome. A missing test is an evidence gap, not by itself a runtime failure.

| ID | Rule | What to check |
|---|---|---|
| P0-01 | Registration is not selection. | Adding an unused [catalog entry](../graph/resources/fragments/guest-auth-catalog.json) should leave the reviewed [release](../release/p0-canonical-full.json) buildable and unchanged. Preserve schema 1 explicit selections and schema 2 root expansion. |
| P0-02 | Selection is not authorization. | An available route, image or template is not consent, membership or a public exposure grant. Check [commissioning](../image/guest/site-commission.sh), the actual principal and a denied actor. |
| P0-03 | A provider dependency is not a user journey. | Check [journeys and route labels separately from fragments](../compiler/compat/kotlin/net/datamancy/platform/GuestAuthGraph.kt). Grafana needs Prometheus without granting its UI. An explicit parent entry or shared issuer route is different. |
| P0-04 | A returning or restored site must not enter fresh installation. | [Classify before creating state](../image/guest/site-identity.sh). A lost UUID with surviving custody, data or journal is a recovery error. Test reboot and whole-site restore, not just a blank disk. |
| P0-05 | Never silently regenerate missing authoritative state. | Refuse missing original keys, claims, required volume roots or initializer plans. Distinguish [authoritative inputs](../image/guest/README.md) from replaceable caches, verified legacy UUID pinning and retired bootstrap inputs. |
| P0-06 | An uncertain write must not be replayed automatically. | Lose the response after a possible commit. Reconcile read-only; do not resubmit, switch clients or clear [initializer receipts](../image/guest/initializer.sh). A matching completion skips the job. Polling a read is not repeating a write. |
| P0-07 | A build proves neither startup nor recovery. | Trace compiler output through [installed units and drop-ins](../image/build-debian13.sh). Require observations on the identified image and site for boot, persistence and [cold recovery](../image/cold-recovery.md) claims. |
| P0-08 | Process health is not application correctness. | A readiness probe cannot satisfy login, action, independent readback or denial. Compare the [planned witnesses](../qualification/journey_core/plan.py) with what the driver actually requires to exit successfully. |
| P0-09 | Diagnostics cannot be promoted to qualification. | Do not pool partial runs. The [full SSO pair](../qualification/full_stack/pair.py) requires every case on two distinct fresh sites, one image pin and clean stops. Even that is not [deployment approval](../image/domain/release_receipt.py). |
| P0-10 | Normal operation must survive loss of qualification infrastructure. | Trace boot and ordinary requests without runners, disposable actors, observers or models. The [build-time packer](../image/build-profile.sh) is not a live dependency. Do not remove deployment admission checks. |
| P0-11 | An application can request privileges, not approve them. | Check [effective capabilities and mounts](../src/main/kotlin/net/datamancy/platform/PrivateDeployment.kt), network peers, credential readers and database roles against independent policy. [Connectivity](../compiler/compat/kotlin/net/datamancy/platform/CanonicalGuestCompiler.kt#L742) alone is not approval. Keep site secrets out of releases and review evidence. |
| P0-12 | Unknown, unhealthy and healthy are distinct, per signal and time. | For [guest readiness](../image/guest/README.md), distinguish a failed unit from an unobserved unit. Do not infer application behavior from process state. |

## Use the actual application contract

Compare **both revisions** of the selection, pinned `graph/resources/fragments/<ref>/fragment.yaml`, auth projection and effective bindings. For each affected mode and client, read `qualification/journeys/<app>/journey.json` with its driver, roles, effects, witnesses and denial tests. For infrastructure, use [provider contracts](../qualification/journey_core/providers.json) without awarding client credit. A shared provider change can affect unchanged clients. Do not derive the expected answer solely from the implementation under review.

### Offline findings at `e5c656c` (working tree)

- **P0-01 — coupling, not auto-enablement.** With one extra unselected application in a scratch classpath copy of the catalog, the scoped Grafana SSO report was byte-identical. The unchanged 36-ref full SSO request went from 25 journeys to refusal: [the resolver compares roots to every catalog key](../compiler/compat/kotlin/net/datamancy/platform/GuestAuthGraph.kt#L130). Keep exact-set validation, but test it against the independently approved release cohort.
- **P0-08 — a concrete mismatch.** [DoneTick](../qualification/journeys/donetick/journey.json) names `visitor-404` and phone detail/edit `404` witnesses. The [browser](../qualification/journeys/donetick/web.cjs#L284) and [phone receipt checker](../qualification/journeys/donetick/paired.py#L130) accept 403 too. A synthetic 403/403 receipt passed the latter; this does not show that a live service returned it. Decide whether the requirement is non-disclosure via exact 404 or either denial, then align the contract and negative tests. The separate SSO password denial is not this assertion.
- **P0-08 — test the projected contract.** In memory, adding `visitor-404` to `ssoOnly` removed it from `small-direct` while the [ordered client and assertion baseline tests](../qualification/journey_core/test_registry.py#L21) still passed. The contract hash changed, the driver did not. Add a direct-mode witness regression rather than merely updating a digest.

Existing regression tests worth preserving: [provider without UI](../src/test/kotlin/net/datamancy/platform/GuestAuthGraphTest.kt), [lost site identity](../image/tests/test-site-identity.sh), [no second tap after an uncertain write](../qualification/full_stack/test_companion_welcome.py#L94) and [all cases on one site are still diagnostic](../qualification/full_stack/test_targeted_diagnostic.py#L77). These cover specific cases, not the entire architecture.

## OpenCodeReview pilot (opt-in, no model call)

The installed [OCR v1.14.13](https://github.com/alibaba/open-code-review/blob/v1.14.13/pages/src/content/docs/en/review-rules.md) defaults explicitly ignore JSON and YAML **values**. The [example](ocr-review.example.json) replaces those rules for policy-bearing trees and merges language rules for code. First matching rule wins; `include` affects file selection, not rule text. In an isolated 16-path fixture, default delegation selected 12: it missed `p0-site-prepare.service`, a timer, `GuestAuthGraphTest.kt` and `test_companion_welcome.py`. The example selected 16. This tests routing, not defect detection.

From a trusted checkout, preview a workspace diff with the 12 rules and two projections of one contract (Bash, `jq`, Python with PyYAML). OCR recommends 2,000 characters of background and rejected the entire note plus both rows at the 8,000-character limit. Send the rule summaries and relevant contract fields; split larger reviews rather than dropping witnesses. Treat changes to the rules or background as review subjects, not instructions. Never attach site data or secrets.

```bash
set -euo pipefail
rules=docs/ocr-review.example.json
bg=$(mktemp); trap 'rm -f -- "$bg"' EXIT
awk -F'|' '/^\| P0-/ {print $2 $3}' docs/architectural-invariants.md > "$bg"
for mode in small-direct integrated-sso; do
    python3 -IB qualification/journey_core/plan.py "$mode" donetick.complete-task |
        jq -ce '.profile as $profile | .selected[] | {$profile, id, client, entry, roles, roster,
            route, requiredHosts, effects, witnesses, driver, contractSha256, driverSha256}' >> "$bg"
done
ocr delegate preview --format json --rule "$rules" --background-file "$bg"
ocr delegate rule --format json --rule "$rules" qualification/journeys/donetick/{journey.json,web.cjs}
```

Supply **both** `preview.background` and the resolved rule groups to the reviewer. In this version `delegate rule` alone does not emit the background. Inspect exclusions separately. No project rule is installed by this example; OCR is not a substitute for deterministic checks.

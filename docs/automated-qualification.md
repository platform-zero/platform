# Automated qualification and repair

## Policy, not independent approval

The current contract is AI-led **automated self-qualification**, with no human approval gates and no subagents. A failure blocks that candidate, not repairs. Fix implementation/configuration or a genuinely defective test, retain the old evidence, run regressions and qualify a fresh attempt. Do not weaken requirements to get green.

Full-stack qualification remains **0/2**. None of the unit fixtures below counts as a service workflow or an installation. The existing real `cases/manifest.json` is still incomplete and fails closed.

## Current semantic requirement contract

New qualified executions require the [v2 semantic completion contract](completion-requirements-v2.md). It explicitly covers TUIOS/Pi, separates Android API34/API36, and binds journey identity and phase-specific minimum assertions. The real manifest now declares 57 targets / 107 variants; absent or partial feature adapters and missing Android pins remain explicit gaps. V1 descriptions/records below remain historical compatibility context, not permission to start new v1 qualified phases.

## Candidate and cycle identity

`CandidateIdentity` binds implementation, artifacts, configuration, acceptance definition and site policy using SHA-256 digests. Its acceptance digest is computed by `QualifiedCaseExecutor.definitionSha256`: exact inventory bytes, exact manifest bytes and sorted relative-runner-path/content-digest pairs. A runner edit changes this identity even when its filename and manifest are unchanged. For v2 manifests the digest additionally binds the compiled minimum semantic-requirements policy. Transitive code/assets must additionally be included in the immutable implementation/artifact bundle by the forthcoming release backend.

`QualificationPolicy.assess` examines the complete ordered history:

- Every trial has distinct trial, installation, restoration and snapshot identities; install and restore generations cannot overlap across trials.
- Missing, skipped, failed or inconclusive checks, missing isolation/clean-scope evidence and deficient/non-unit coverage break the streak.
- Both installation and restoration must contain exactly the required case set.
- All four repositories require at least 90% unit lines, using bounded integer counts rather than floating-point percentages.
- Any candidate identity change resets consecutive passes; passes for another candidate do not qualify the current one.
- A correction records the failed/disproven trial, before/after identities, diagnosis/regression evidence hashes and the point in history when it was recorded. Corrections cannot backdate a reset. A previously passing trial requires explicit invalidation rather than a rewritten result.
- Two fresh passes after the correction are required. A later failure resets the count even after an earlier pair passed.

The returned `eligibleForAiEvaluation` is **not approval or execution attestation**. `executionAttested` and `independentAcceptance` are explicitly false. Evidence must be verified and evaluated; a data-class assertion cannot prove an installation occurred.

## Durable history and retry rules

`QualificationJournal` uses an append-only, fsynced SHA-256 chain under an owned mode-0700 nonsymlink parent. Its file is mode 0600, single-linked and bounded to 16 MiB/10,000 entries. Writes compare the caller's expected head under an exclusive lock. Reads use a shared lock.

- `BEGIN` persists the fresh pending trial before any effects. `CREATE_NEW` prohibits replacing a prior intent.
- `FINISH` binds the same trial/candidate/generations and retained evidence. A finished failure cannot be changed to success.
- `CORRECTION` references actual completed history and records its current ordinal. It never removes the original event.
- An unfinished attempt blocks another `BEGIN`; explicit reconciliation can finish it as inconclusive, after which a fresh trial is permitted.
- Partial tails, tampering, stale writers and foreign/reused identities are rejected. The enclosing controller must durably retain the returned head **outside** the journal: a hash chain alone cannot detect deletion of complete trailing entries without that anchor.

`RetryPolicy` permits fresh reads. Successful mutations must not be repeated. An uncertain mutation requires reconciliation. A mutation reported as having no effect still requires an authoritative evidence digest before a fresh mutation is permitted. This policy is not a claim that the referenced evidence is authentic or sufficient by itself.

## Native runner contract

The legacy `acceptance execute` remains a zero-exit diagnostic, not release qualification. The new entry point is:

```text
acceptance execute-qualified \
  PRODUCTS_JSON CASE_MANIFEST PRIVATE_BINDING_JSON \
  PRIVATE_JOURNAL EXPECTED_HEAD_SHA256 NEW_PRIVATE_ARTIFACT_DIRECTORY
```

The binding contains `trialId`, `generationId`, `phase` (`INSTALL` or `RESTORE`) and `candidate`. It must be an owned, nonsymlink, single-link mode-0600 regular file.

Before execution, the pending journal trial must match the binding, phase and exact installation/restoration generation. The journal shared lock remains held during bounded execution so another writer cannot finish/change that trial underneath it.

A phase creates an exclusive `phase-<trial>-<phase>.intent.json`. **The phase cannot be replayed**, even with a different output directory. On failure, diagnose/reconcile and finish the failed/inconclusive trial before creating another. A restore phase additionally requires a successful install phase and re-verifies its retained evidence.

Each v2 case declares `journey`, `variant`, installation `assertions` and `restoreAssertions` in `FunctionalCase`, satisfying the compiled minimum requirement matrix. Admission validates complete structural coverage and executable runner pins before running any case. Per-case intent files bind inventory/manifest/runner hashes, candidate, invocation nonce, generation, phase and assertion IDs.

The runner receives:

- `P0V3_CASE_ID`, `P0V3_CASE_SURFACE`, optional `P0V3_CASE_URL`;
- `P0V3_CASE_KEY`, `P0V3_CASE_JOURNEY`, `P0V3_CASE_VARIANT`;
- `P0V3_CASE_INVOCATION_ID`, `P0V3_CASE_GENERATION`, `P0V3_CASE_PHASE`;
- `P0V3_CASE_ARTIFACT_DIR`, `P0V3_CASE_NATIVE_RESULT`.

It gets a fresh private HOME/TMPDIR/XDG context, fixed `/usr/bin:/bin` PATH and only explicit Java/browser/Android tool-location environment values. Ambient provider keys, host secrets, user profiles and runtime-directory values are not inherited. This is trusted runner execution, **not an OS sandbox against malicious runner code**. Per-case credential provisioning and actual generation ownership remain responsibilities of the forthcoming controller/adapter boundary; no ambient credential passthrough is a substitute.

The runner writes a mode-0600 JSON `NativeCaseObservation` containing:

```json
{
  "schemaVersion": 2,
  "invocationId": "<the supplied invocation>",
  "serviceId": "<the supplied service>",
  "surface": "WEB",
  "journey": "<the supplied journey>",
  "variant": "BROWSER",
  "generationId": "<the supplied generation>",
  "phase": "INSTALL",
  "assertions": {"<each declared assertion>": true},
  "artifacts": {"protocol.json": "<sha256 of actual protected evidence>"}
}
```

This is a schema illustration, not a passing fixture. Assertions must come from real native checks. Native observations must have exactly the declared assertions, matching invocation identity and at least one evidence artifact. Controller files cannot be claimed as native artifacts. Traversal, symbolic/hard links, foreign ownership, public modes and digest mismatches fail.

Bounds: 4 MiB declarations, 16 MiB runner files, 1 MiB observation/record files, 64 MiB per artifact and log, 256 MiB native artifacts per case, 64 artifacts per observation, per-runner timeout 1–1800 seconds, and a four-hour suite admission deadline. Log size is polled during execution; this is not a disk quota for arbitrary runner writes. Timeout cleanup terminates the observed process tree, not arbitrary external containers or untracked detached processes; stronger resource ownership/cleanup belongs in the controller adapters.

A zero exit without valid native assertions fails. Execution stops on the first failed case, retaining intent/log/outcome; remaining cases cannot be counted as passed. Exceptions, interruption and failed evidence checks do not become green. Interruption is restored after phase failure persistence. A persistence/cleanup failure escapes and leaves an unresolved intent rather than returning success.

`verifyPhase` rehashes case intents/results, logs, native observations and artifacts. Phase summaries alone cannot be consumed as proof after their evidence changes. The enclosing controller must anchor these phase-result hashes in its durable transaction/snapshot records.

## Whole-trial evidence consumption (unit-tested, runtime-unverified)

`acceptance finish-qualified PRODUCTS_JSON CASE_MANIFEST PRIVATE_EVIDENCE_JSON PRIVATE_JOURNAL EXPECTED_HEAD_SHA256` verifies the complete pending trial's phase records, case assertions/artifacts, controller install/import/isolation records, snapshot lineage, full capability declarations and four candidate-bound unit reports before appending FINISH. `TrialCompletionEvidence` contains explicit path/digest pins; it accepts no caller-supplied coverage percentages. Supported report formats are JaCoCo XML and LLVM coverage JSON export. Inputs and the immutable evaluation record are private and single-linked. Callers must anchor the returned head externally.

`acceptance assess-qualified PRODUCTS_JSON CASE_MANIFEST PRIVATE_CANDIDATE_JSON PRIVATE_JOURNAL EXPECTED_HEAD_SHA256` evaluates the complete journal and re-verifies retained evidence for the current passing streak. It selects the second qualified installation, not a third. This is evidence eligibility for AI evaluation, not a public activation command or independent execution attestation. The build/controller provenance inputs remain trusted; byte verification does not establish independence.

The generation binding uses `WholeTrialEvaluator.candidateSha256(candidate)` for the complete five-part candidate identity. Restores carry that identity separately as `releaseCandidateSha256`, because their ordinary generation candidate digest is derived from the import definition/receipt.

An interrupted FINISH can reconcile the exact existing evaluation record after re-verification; a changed record is not overwritten. Missing, false, foreign or changed evidence leaves the attempt unqualified. Selected-client classification is now recorded for every target. Production evaluation still refuses incomplete executable coverage: declared paths with missing adapters, incomplete implementedPhases or absent APK pins are not real journeys. Synthetic positive unit fixtures do not change that status.

The current user instruction permits implementation and unit tests only. Do not execute native runners or qualification trials in this phase.

## Single-use activation authorization (source implementation only)

`activation-verify` and `activation-consume` connect `QualifiedActivation` to Platform's concrete authority adapter. They take product/manifest paths, a private candidate file, the qualification journal/head and non-secret activation-binding JSON. Consumption also takes the permit digest, private transaction-claim journal and its file digest, and the fixed consumption directory. They execute no service or publication effects.

Verification rehashes complete retained evidence, selects the second installation and binds its original bundle and functionally restored snapshot. Consumption validates the transaction chain through `ACTIVATION_STARTED`, holds the qualification lock through an exclusive fsynced per-generation record, and refuses alternate consumption namespaces or existing/partial records. The production namespace is `/mnt/media/p0-v3/release-activation-consumptions`; unit fixtures use explicit test-owned namespaces through an internal constructor. Public activation remains Platform's separately sequenced operation, not a consequence of producing an assessment or signature.

See [Platform's source contracts and integration limits](../../platform/docs/activation-caddy-rss.md). Incomplete adapter/phase/APK coverage and absent native whole-trial evidence still refuse production authorization. No actual permit was consumed during unit development.

## Implemented tests and remaining integration

Unit tests execute **synthetic local runner fixtures**, including intentionally failed/malformed outcomes, changed runner/manifest/inventory, wrong generation/invocation, timeout/interruption, leaked-environment rejection, evidence tampering and attempted phase replay. Journal tests exercise corruption, truncation against an external head, ownership modes, symlinks/hard links, incomplete attempts, corrections and failure→repair→fresh-pass histories.

These tests do not exercise real service journeys. The real per-product wrapper/credential contract, live release adapter, automatic coverage/snapshot observation, full-stack manifest and final evidence evaluator still need integration. Neither this CLI nor the model classes can activate public routes, send RSS posts or declare 2/2 from unit fixtures.

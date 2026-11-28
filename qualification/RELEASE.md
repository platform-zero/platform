# Historical V3 full-stack release criteria: two qualification cycles

**Historical controller policy, not P0 VM approval.** The criteria below describe the separate full-stack controller and its evidence format. They are not prerequisites for building, booting, updating, or restoring the P0 appliance. No current pass or execution authority is implied.

**Local-only scope.** The candidate and schema-3 trial/result record `LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE` and temporary policy `AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED`: managed Pi RESTORE may reuse the already-authorized private host-broker subscription, not invent a project key or require a new manual owner PKCE sign-in. This is narrowly scoped to managed Pi, not other workload identity. Every counted cycle requires genuine local encrypted backup, verified local age-key decryption, distinct isolated imported target, original-state/issuer/auth/functional readback and source/target fences. Independent **offsite custody is DEFERRED_UNVERIFIED**, must not block local 2/2 and must not be labeled achieved or replaced with a dummy offline-handoff receipt. Never expose OAuth/age identities, unseal shares or bearer material in trial evidence, CI or logs. This specification grants no permission to resume work, run tests or acquire artifacts. Coverage is diagnostic, not a percentage gate. The implementation assistant evaluates real recorded evidence. Call the result **automated self-qualification**, never independent acceptance. Stop at activation readiness; public production cutover and historical RSS publication remain unauthorized.

A green unit test, a complete manifest, an HTTP smoke test or fabricated receipts cannot count as a completed cycle.

## Failures are repairable

**A failure blocks that candidate from passing, not authorized engineering.** Within an active execution assignment, the AI diagnoses, changes code/configuration, fixes genuinely defective tests, rebuilds and reruns. A user pause or hygiene-only mode still prohibits this runtime repair loop. Keep failures and corrections as separate linked records. Do not weaken requirements, conceal a failed test or rewrite its result.

A later successful run is a new result. Read-only/safely repeatable checks may be rerun. Potentially accepted mail, posts, transactions, callbacks or initialization require authoritative reconciliation before any retry, or new isolated fixtures. Never remove intents/fences to force replay.

Any final-cycle failure or relevant implementation/artifact/configuration/test-definition change resets the consecutive count to zero. Correct it and run two fresh complete cycles. Editorial-only changes outside qualification inputs do not reset it.

## Safety boundary

Use this host, dedicated v3 stores and fresh explicitly owned generations. Existing component fixtures, failure fences, protected backups, unrelated services/accounts/public routes, other media and `software_lab` are outside cleanup scope. Enumerate and audit disposable resources before any removal; ambiguity fails closed.

Do not reboot/power-cycle this shared host or change shared sysctl, trust, sudoers or unrelated network policy. Do not evict protected fixtures to make room. Admit work using measured resource reservations, serializing disposable phases as necessary.

No off-host durability, independent offsite key custody or Internet mail delivery/MX/reputation qualification is claimed by this local release. Local age encryption/decrypt proof does **not** establish offsite recoverability. Native private SMTP/IMAP and mail-client workflows remain required.

## Qualification before the final cycles

1. Resolve every selected family's process, state, credential, route and acceptance contract. Keep the 39-family inventory; include OpenBao/Keykeeper, Worklane/TUIOS/Pi, identity/onboarding, human/agent authorization, all nine RSS packs and helper/job outcomes.
2. Supply meaningful real-domain browser workflows and native protocol/helper checks. Run applicable Android workflows on APIs 34 and 36; package installation/launch alone is not a journey.
3. Run relevant regressions during development; keep unit results separate from real workflow evidence. Coverage reports are optional diagnostics, not an additional release gate. Production local qualification requires schema 3 with a source/target-bound native local-age-decrypt result. It permits empty `unitReports` and validates any supplied reports without a percentage quota; historical schema 1/2 are unit/legacy evidence, not a new local 2/2 pass.
4. Verify daily automated local encrypted backup and weekly isolated functional restore, including the necessary databases, mutable state, identities/permissions, configuration and key material. Archive listings do not establish recovery.
5. Exercise update, migration, interrupted operation, certificate lifecycle and pre-write rollback. After possible external writes, isolate/reconcile rather than overwriting state with an older snapshot.
6. Freeze the candidate's implementation/artifact/configuration/site-policy and acceptance-definition hashes. Test-definition identity must include runner bytes, not just unchanged filenames.

## Each of the two cycles

1. Record fresh install/restore identifiers, exact disposable resource scope, versions/digests, test inputs, candidate binding and protected backup destination. Verify empty initial state and no shared mutable application volumes with fixtures or another cycle.
2. Install the complete stack through the actual release CLI. Every selected family and required helper must be accounted for; no silent skips.
3. Run all required real-domain browser, Android, protocol/helper, identity and authorization checks with exact invocation-bound evidence. Keep redacted logs, traces, native observations and artifacts bound to invocation/generation/runner hashes.
4. Exercise that installation's local encrypted backup schedule; prove actual local age-key decrypt/readback of the original Bao init without printing plaintext, and restore its resulting snapshot into a distinct isolated target. Keep restored outbound jobs fenced. No offsite recipient or handoff ACK is required or claimed.
5. Rerun all functional cases against the restored target and its policy-listed test routes. Verify actual persisted data, cryptographic identity, permissions/revocations, lane access and RSS deduplication; prove source/target isolation.
6. Retain evidence and the AI evaluation. A failure remains failed while the implementation is corrected. An unfinished/uncertain trial requires reconciliation; it cannot be blindly replayed.

Cycle two must use fresh installation, snapshot and restoration identities. It cannot reuse the first running installation or its restored state. Relevant changes or failures restart the sequence at zero.

## Release decision

Only a complete pair of consecutive, candidate-bound cycles supports **2/2 automated qualification**. The AI may approve evidence that passes every requirement; it cannot turn failures into passes by assertion. Select the second installation and its functionally verified restored snapshot. Retain previous-good artifacts and recovery points, and stop at activation readiness. Under the historical controller policy, later public activation used a separate authorized release transaction. None of these results authorizes or verifies public activation of the P0 VM.

`ReleaseGate` and `QualificationPolicy` validate supplied invariants; neither proves execution. The [qualified runner/journal contract](docs/automated-qualification.md) defines the interface. An Android catalog pin is source metadata, not signer corroboration or a native journey. Existing unit fixtures do not count toward either cycle.

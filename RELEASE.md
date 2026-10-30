# V3 release gate: two clean reinstalls, each with restore proof

**Status: 0/2 verified.** This is a procedure, not evidence. A green unit test, static manifest, HTTP smoke test, or synthetic receipt must never be described as a completed reinstall.

## Safety boundary

The only disposable resources are newly created v3 namespaced containers, volumes, dedicated host-local site inputs, and `/mnt/media/p0-v3` paths explicitly marked for this release. Existing `/mnt/media` content, active `software_lab` Worklane lanes and Podman store, other accounts, unrelated containers, and production routes are never part of cleanup. Before either install, enumerate resources to be removed and abort if the scope is ambiguous. Preserve encrypted backup snapshots outside the cleanup target.

## Qualification before the 2/2 attempts

1. Reconstruct the metadata and acceptance action of every selected inventory ID. Helpers and jobs need outcome tests; installed web UIs need meaningful Playwright user journeys through real `datamancy.net` routes; selected Android-capable services need journeys on actual emulators. Include new v3 components (Keykeeper, SSO, lanes) in the relevant checks even if not among the 89 old catalog IDs.
2. Capture per-repository unit coverage from executed tests. Each completed implementation must meet at least 90% unit coverage, independently of browser, Android, restore and end-to-end checks.
3. Demonstrate the automated backup written to a dedicated `/mnt/media/p0-v3` location; identify encrypted secrets, databases, mutable volumes, users/permissions, configuration, and key material needed for a functioning restore. A listing of archives is not restore proof.
4. Prepare a disposable restore target that cannot overwrite the running installation. Verify that the restored state is functional, including SSO login, vault grant/read/revoke, Element sharing, lane access and application data, not merely that processes started.

## Attempt 1, then attempt 2

Execute **the entire sequence twice back-to-back**, without changing the acceptance definition between attempts:

1. Record installed v3 resource inventory, backup snapshot ID, version/commit hashes, test inputs, host boundary and time. Tear down **only** enumerated disposable v3 resources; verify the new install starts clean. Do not delete the protected backups.
2. Install every selected module's required deployment components and the new v3 infrastructure. Missing catalog IDs must be classified and accounted for rather than silently skipped. Record fresh deployment identifiers and command output.
3. Run all real-domain Playwright journeys, Android emulator journeys, headless/helper outcome tests, human and agent authorization cases, and backup tests. Require every selected ID's applicable checks to pass. Run coverage verification. Retain test logs, browser traces and emulator artifacts, with secret redaction.
4. Take a fresh automatic backup, then restore **that attempt's** snapshot into an isolated target. Re-run the functional checks against the restored target via its real-domain test route, including persisted state and permission/revocation. A backup file that cannot be retested does not pass.
5. Save the install and restore evidence with the snapshot ID and attempt number. Attempt 2 must start from another verified clean install, not reuse attempt 1's running containers or its restore target. A failure resets the consecutive success count to zero; correct it and restart the two-attempt sequence.

Release is **2/2** only after an integration reviewer has independently checked both attempt logs and the actual functional and restore results. Unit tests or exit-code-only shell receipts cannot substitute for this evidence. Until then, report the exact count as 0/2 (or 1/2 if the first real attempt passes). No off-host backup durability is claimed for this release.

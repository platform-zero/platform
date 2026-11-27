# Qualification inputs and historical site inventory

**Input requirements, not execution authority.** The effective policy retains platform/deployment NO-VM and supervised file ownership. The newer user clarification, “oh! when i said no vm i meant to exclude android vms”, narrowly permits the supervised, isolated, candidate-pinned API34/API36 Android QEMU/KVM **test** path. It does not permit general VM work. Only the currently assigned execution owner may execute after exact image/APK/AVD/guest gates; no existing helper script alone is authority. Preserve all 107 variants; previous VM boot diagnostics remain diagnostics, not a qualification pass. See [ANDROID.md](ANDROID.md) and the superseded historical [CORE-STOP-VM-20261117.md](../.coord/three-worker-completion/CORE-STOP-VM-20261117.md). The former source-only ban is superseded. Real trust, correct credentials, exact route/state ownership and meaningful client workflows remain technical requirements. Do not alter unrelated routes/accounts or request secrets in chat. Public production cutover and historical RSS publication remain unauthorized.

**Current local-recovery/credential scope:** for the local 2/2 candidate, restored managed Pi may inherit the already-authorized host-broker subscription; do not request a new project API key or owner PKCE login solely for that managed use. Source/target isolation, selected issuer/target auth, original-state/functional readback and locally verified age-key decrypt remain mandatory. Independent offsite custody/handoff is deferred, **not a local gate and not achieved**; no offline receipt may be manufactured. Candidate and trial evidence bind this scope/temporary credential policy without recording OAuth/age/unseal secrets or sending them to CI. See [RELEASE.md](RELEASE.md).

## Admission requirements and currency

Qualification requires approved producer trust/provenance and authentic signed input
and artifact closure, not a self-declared substitute signer. Historical missing-key,
catalog-directory and APK statements are not current observations. Do not ask the
operator to supply them based on an old checklist. Acquisition or issuance requires evidence of a current missing input and its own assigned scope. Never paste private keys.

Read actual selected `cases/android-apps.json` and source-bound receipts when assessing
client custody. A pin's presence does not establish signer corroboration, installed
custody or a successful journey. Keep source metadata, native proof and unknowns separate.

## Historical inventory (not a current host or route observation)

The numbered list below preserves earlier planning and component observations. Its 89-ID
inventory, Cloudflare status and emulator/APK results are historical, not current scope,
route authority or qualification evidence. Current scope is **39 products / 57 targets /
107 variants**, with **0/2** complete qualification cycles.

The following numbered list is historical only: it is not a current request for routes,
accounts, permissions or credentials. Current requirements must be checked against the
selected graph and its current evidence. **Do not paste tokens, vault keys, personal
passwords or recovery shares into chat or Git.**

1. **Inventory authority resolved:** the owner confirmed the IDs and module assignments outlined in this conversation are authoritative. The 89 IDs in `../platform/src/main/resources/services.json` are grouped under 46 named modules; the earlier 57-module count is superseded, and no extra modules should be invented. A [provisional upstream-linked 89-ID matrix](../platform/docs/catalog-proposal/MATRIX_TABLE.md) now records candidate semantics, routes and actions, with [explicit unknowns](../platform/docs/catalog-proposal/INTEGRATION_INPUTS.md). It does **not** supply the selected product/version/digest, exact local helper implementation, dependency graph, persistence map, or authoritative acceptance behavior; old P0 implementation code is not design authority.
2. **Real-domain routes:** approve the hostnames and Cloudflare origin/certificate approach for `datamancy.net`. Currently Cloudflare returns 521 because nothing listens on origin 443. The host's unprivileged-port threshold is 1024, so a rootless v3 process cannot bind 443 directly without a separately approved privileged socket/proxy or host policy. DNS/API credentials and TLS private keys must remain host-local and encrypted; provide a controlled way to install them, not plaintext in the repository.
3. **SSO and accounts:** human/agent subject registry, agent identity issuance rules, approved host Linux usernames for human lanes, protected legacy accounts, and how person-to-lane onboarding should be authorized. Distinct agents retain the same application capabilities and sharing policy as humans.
4. **Service data and restoration:** identify authoritative mutable volumes, database backup consistency hooks, encryption/recovery-key custody and permissible disposable v3 resources. Reserve a dedicated `/mnt/media/p0-v3` backup destination; existing media directories and the running `software_lab` lane are protected.
5. **Android tooling prepared (historical observations only; NOT a pass):** earlier documents claimed accepted SDK licenses and KVM access. API 34 and API 36 emulators previously booted in isolated v3 AVD homes; `gerald` was added to `kvm`. Those QEMU/KVM boots remain diagnostics, not qualification. Only the newer user's Android-test exception plus the current supervised guest/claim/image policy permits a new core-owned run. Six official Android client APKs are pinned and checked, and the ntfy app completed a **localhost component** publish/read/restored-server journey on both emulator APIs. Still required: compatibility for selected deployed versions, other applicable clients, authorized accounts, and genuine app workflows against real `datamancy.net` routes (see [ANDROID.md](ANDROID.md)).

Until these are settled, local unit tests, an offline Quadlet plan, and isolated ntfy/PostgreSQL service sandboxes and a disposable Keycloak/OpenBao browser sandbox cannot certify either of the required two full-stack reinstalls.

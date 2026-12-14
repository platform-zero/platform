# OpenBao journey plan — sign in, use a secret, lose access

**[Diagnostic drivers and offline tests](../journeys/openbao/README.md) written; not VM-verified or scored.** Start with the native Web UI as the next SSO case. The existing 32-case result does not include OpenBao. Keep the [provider checks](../journey_core/providers.json) for sealed boot, custody and recovery separate from user access.

**User story:** Alice signs in with Keycloak, saves a project secret and updates it. Bob can sign in too, but cannot discover or read it. When Alice loses membership she can no longer fetch it, even from her open session.

## Before the journey

- Use a fresh disposable site, a private HTTPS OpenBao origin and an explicitly authorized, independently commissioned and unsealed vault. No public vault route, automatic unseal, root token or recovery keys in the journey runner. If custody is unavailable, report **blocked**.
- Verify the generated VM actually serves the native UI and supports Keycloak OIDC with trusted TLS, exact callbacks, PKCE S256 and MFA. A running, sealed `bao` process or a gateway login does not meet this gate.
- Follow the [native principal design](../../graph/components/openbao/README.md). Bind each verified issuer + subject to its own Bao entity through the actual auth mount accessor. Login grants session management only. One explicit internal group grants list, read, create and update in one versioned KV scope. Start with Alice as its only member. No new personal-vault abstraction or automatic grants.
- A separate fixture operator controls only the test membership. A read-only observer verifies entity bindings, membership and policies. Neither session is available to the user clients.

## First case: `openbao.version-secret` (proposed)

| Step | Required observation |
| --- | --- |
| 1. Sign in | In Playwright, Alice follows OpenBao’s native OIDC flow through Keycloak MFA. Verify the returned Bao entity and group-derived access. No pasted token. |
| 2. Create and edit | In the UI, create a unique synthetic secret as version 1 and update it to version 2. Verify both values in memory. Check that a stale version precondition is rejected and version 2 remains current. |
| 3. Reopen | End the Bao session, retain the Keycloak session and sign in through OIDC again. Verify the same entity, a new Bao session and both original versions from fresh server reads. A scoped independent read corroborates the UI; it cannot do the UI writes. |
| 4. Prove isolation | Bob signs in successfully in a separate browser context. Require native Bao permission denials for listing, reading the known path and updating it. Alice also cannot administer policies or destroy versions. Hidden buttons and login redirects do not count. |
| 5. Remove access | The fixture operator removes Alice from the group. With the **same still-valid Bao token**, verify self-lookup succeeds but new list, read and update requests are denied. Restore membership explicitly and verify version 2 is unchanged. Do not confuse expiration with revocation. |
| 6. Retire sessions | Verify native logout invalidates each Bao token, including self-lookup. Test Keycloak logout separately: a fresh OIDC sign-in must require authentication. Do not assume ending either session ends the other. |

Use valid requests for denial checks, including the current version for attempted updates. Stop on an uncertain write; never replay it. Record only redacted outcomes, version numbers and non-secret identity references. No values, credentials, callback URLs, response bodies or traces. An optional diagnostic screenshot may show **only** a safe synthetic version-history view, never revealed values.

## Rollout and separate proofs

1. **Web first.** Implement once under `qualification/journeys/openbao/` using shared identity, browser and routing helpers. Start with `small-sso`, then run on fresh `integrated-sso` and `integrated-domain` sites. Keep Bao private in both. Only count an expanded suite after all selected cases pass together on one site. Formal two-site qualification remains separate.
2. **Native CLI.** Test `bao login` via OIDC in an isolated token-helper context with a real browser callback. Repeat the version, denial and revocation checks on its own record. See [native UI/CLI acceptance](native-bao-acceptance.md).
3. **Agent authorization.** Authenticate a distinct workload identity without borrowing Alice’s session. Prove denial before assignment, equivalent access through the same group and loss of access on removal while Alice retains hers. This is [authorization parity](native-human-agent-authorization.md), not another browser SSO pass.
4. **Cold restore.** On an isolated restore of the original Bao and Keycloak state, verify original entity, alias, group and policy bindings **before login**. With fresh sessions, recheck the original versions and Bob’s denial. No re-enrollment, setup replay, membership changes or secret writes.

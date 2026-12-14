# Private OpenBao diagnostics

These are explicit first-use diagnostics, not additions to the 32-case suite. No provider, live-repeat, domain, recovery or pair credit. See the [journey requirements](../../docs/openbao-journey-plan.md).

From the checkout, inspect the plans without opening a site:

```sh
python3 -B qualification/journey_core/plan.py small-sso openbao.version-secret
python3 -B qualification/journey_core/plan.py small-sso openbao.cli-version-secret
python3 -B qualification/journey_core/plan.py small-sso openbao.agent-authorization
```

`openbao_scoped.py PROFILE BEHAVIOR --selection` emits only the compiler selection. Use fresh, independent fixtures. Start with Web. The two human cases select `disposableOpenBao: human`; parity selects `parity`, adding dedicated machine and negative-control clients. `integrated-sso` selects the full graph, not a full-suite invocation. `integrated-domain` is planning only: the executor rejects it. No public Bao route is added.

## VM handoff — not a self-contained launcher

- Use the [Debian build and boot interfaces](../../../image/README.md) and existing disposable VM admission protections. The selection and commissioning policy must agree (`--disposable-openbao human` or `parity` in addition to the disposable profile). No existing image, site, credentials or result is an input. A sealed boot is only a provider observation.
- `GuestOpenBaoAuth.kt` projects private issuer trust, exact callbacks and new synthetic accounts. The private mailbox verification, password change and TOTP enrollment must be completed before the returning-user tests. No operator account goes to a client.
- `commission.cjs` builds **requests only** for independent, authorized fresh-install custody. It does not initialize, unseal, exchange a root token, apply settings, issue credentials or establish transport. Use verified Keycloak subjects, actual mount accessors, read-back entities/aliases and explicit Alice-only initial membership. The setup owner must supply the confidential human client secret privately to Bao, never to the test. `contract.cjs` defines the exact policies and readbacks. The three separate scoped sessions are the read-only observer, one-record reader and membership-only operator. No admin token, setup replay or automatic unseal is supported.
- `run.cjs` is a single-case client, **not** a VM or custody producer. An independently trusted owner must verify the image and plan, reserve a fresh record and supply an isolated non-root loopback-only namespace with verified browser CA trust and private peers at `bao:8200` and `auth.p0.home.arpa:443`. CLI also needs the pinned `/usr/bin/bao` and its private loopback callback. No host DNS, trust changes or LAN listeners. Use a fresh private HOME and tmpfs, sanitized environment and `PW_JOURNEY_SITE=scoped-arpa`.
- The three arguments are behavior ID, owner-pinned SHA-256 of the admission bytes and a new absolute evidence file in a private 0700 directory. FD 3 is the short-lived JSON admission and FD 4 the separately hashed private JSON projection; both must be pipes. See `admission`, `project` and `contract.validate` for exact fields. The digest binds bytes; it is not independent authorization. Never pass the projection on argv, through logs or via the evidence file. Timeout and discard the namespace on failure. Stop on any incomplete or ambiguous operation; do not retry, repair membership or reuse the fixture.
- `cold.cjs` is a separate human readback helper only. It requires original protected fixture and version digests, independently verified restored identities and cluster, fresh sessions and an isolated target. It accepts no membership operator. It does not perform capture, restore or commissioning.

## Offline checks

```sh
node --test qualification/journeys/openbao/test-openbao.cjs
python3 -B qualification/journeys/openbao/test_profiles.py
bash qualification/journeys/openbao/test-commission.sh
```

Also run `GuestOpenBaoAuthTest` and `GuestAuthGraphTest` with the repository test toolchain. Protocol doubles test client behavior and fail-closed decisions, not served Keycloak MFA, real Bao ACL enforcement, native audit, or a qualified VM.

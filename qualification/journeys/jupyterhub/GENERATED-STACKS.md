# Generated JupyterHub private workspaces

The [Notebook-root selections](../jupyter-notebook/GENERATED-STACKS.md) resolve their Hub parent through the shared graph. This report scores the parent separately: ordinary Alice and Bob get fixed, private workspaces through the Hub. The browser accesses the same `notebooks.p0.home.arpa` URI in both builds with verified TLS. Hub's OAuth to the assigned worker is not a Keycloak login; no worker port is exposed.

## Direct

[Selection](../jupyter-notebook/stack-direct.json), Debian SHA-256 `66cd7b2f232bd91f0d325b89c1e11c8038d91e3b69dd92b01d80bc41d9f69154`. `HUBNATIVE1` commissions distinct native credentials. Neither Keycloak nor its gateway is installed.

| Fresh site (`workspaces.HybLghPw`) | Ready | Private file | Unallocated spawn | Exit |
|---|---:|---|---:|---:|
| `direct1` | 34 s | `field-5c86a10821aa.txt` | 403 | 0 |
| `direct2` | 35 s | `field-c05edcdc8251.txt` | 403 | 0 |

Alice uploaded and read her file in the shipped Lab UI, then reopened the same content after a worker restart. Bob's fresh workspace did not contain it. Bob saved a different file at the same relative path; each independently reopened their own exact content. The unallocated native user received the Hub spawn 403. Both workers stopped before disposable context and VM cleanup. Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/jupyterhub/run.py --direct IMAGE PRIVATE_SSD_SCRATCH`. Redacted receipts under `/mnt/media/p0-qualification-scratch/hub-auth.WNAAnfYd/`.

## SSO

[Selection](../jupyter-notebook/stack-sso.json), Debian SHA-256 `b056cf302f041740fbde437084fbc08c3c2812eb11afb3eb64283a5eb81166f3`. `HUBSSO1` binds the three commissioned `(issuer, sub)` identities to fixed Hub accounts. Only the controller has issuer egress, via verified TLS. Hub's confidential `notebooks-hub` client uses S256 and the exact `/hub/p0-oidc/callback`; PyJWT 2.15.1 verifies the RS256 token and claims before Hub can issue its own session. It does not use email or mutable names to locate the allocation. Alice has only the Keycloak self-profile permission needed for the independent account-console witness.

| Fresh site (`hub-witness.gqWD8nnd`) | Ready | Private file | Issuer subject bound to Alice | Unallocated spawn | Exit |
|---|---:|---|---|---:|---:|
| `sso1` | 125 s | `field-462d3ffffef7.txt` | `2db7e070-56cd-45a1-b099-a26a8428f37f` | 403 | 0 |
| `sso2` | 127 s | `field-3927fe4ed147.txt` | `4b5042fe-3148-4773-b505-71319f72bc91` | 403 | 0 |

Both repeated the private-workspace action and separately refused the OIDC-authenticated unallocated account. In a fresh context the account console verified Alice's rotated password, OTP and stored verified mail. Its subject matched the commissioned Hub binding. With no Hub session, the warm issuer returned to Alice's allocation without a second password POST; Lab reopened the exact file. Issuer sign-out left Hub intact; native password POST was 403. Hub sign-out removed its cookie and the next Hub entry prompted at the issuer. Teardown removed both writable guests and disposable clients. Use the direct command above with `--sso`. Bundle binding, scoped Guest and Hub tests, and commissioning checks passed.

Excluded: the `workspaces.HybLghPw/sso1` and `hub-return.owOknEFu` pilots lacked the scoped console role; the `account-role.X7ulxs9g/sso1` pilot used the old fixture handoff allowlist. Notebook persistence evidence uses its own scored image and receipts.

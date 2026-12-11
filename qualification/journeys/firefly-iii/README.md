# Firefly III: household ledger

For the qualified generated direct and SSO stacks (ledger, manual importer, admission and sign-out), see [generated stack receipts](GENERATED-STACKS.md). The results below use the earlier finance selection.

Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/firefly-iii/run.py IMAGE SCRATCH` with an image built from [the finance selection](../../../release/p0-qual-firefly.json). Each invocation commissions a new writable site with `--private-owner-mail --finance-peer ledgerpeer`. The owner and the peer each enroll with the issuer, verify their own mail and complete Firefly first use in separate browser contexts. No wallet, expense or balance is seeded.

**Gate:** the owner must see a €100.00 wallet, record a €12.34 expense in the UI, then sign in afresh and see both the register entry and a current balance of €87.66. The peer must have a working ledger of their own without the owner's wallet or expense. Require two successful fresh sites. Neither an account form redirect nor missing rows in a broken list count.

**Observed on Firefly III 6.7.9:** the original guest SSO request failed before issuer login (`invalid_scope`). Restricting the guest finance proxies to the registered `openid groups` scopes let the callback complete. Firefly then generated an HTTP redirect behind the TLS terminator. Setting the HTTPS FastCGI parameter on the guest application's front controller fixed that redirect without trusting a client-supplied header. Both users reached the first-use form over HTTPS.

**Why the wallet appeared missing:** on `f9a3705e2b80f6f75cfe53f45f97e6d5afa95441d3a41fae64ec8741e7167ccd`, the asset-page document returned 200 with zero data rows. A fresh trace (151 s to ready) identified `GET /api/v1/preferences/lastActivity` returning 403, *before* the stock UI could request the account list. [Upstream bootstrap](https://github.com/firefly-iii/firefly-iii/blob/v6.7.9/resources/assets/v3/js/boot/bootstrap.js) waits for that preference. The guest routed every API request to the native transport, which correctly strips browser cookies and requires Passport bearer authorization.

The guest now sends the ledger UI’s enumerated reads and its same-origin transaction POST with a CSRF header through the existing Firefly SSO proxy. The header selects a transport, not an identity or a permission: Firefly still validates the session and CSRF and checks the issuer subject against the API user. Explicit Authorization, the token endpoint and unlisted operations retain the original native handler. The driver neither issues a native token nor creates or reads ledger data in lieu of the UI.

**Two consecutive fresh-site passes** on QCOW2 `1ae3a5c3dd1277f9d3bf043e21fc3713686b9017ee8a8c56e1d031234e9520ef` (both exit 0):

| Wallet and market-visit suffix | VM ready | Opening → expense → fresh balance | Peer: wallet / transaction links |
|---|---:|---|---|
| `af9cc094e0c2` | 155 s | €100.00 − €12.34 = €87.66 | 404 / 404 |
| `c084ab7814b0` | 161 s | €100.00 − €12.34 = €87.66 | 404 / 404 |

Each fresh owner saw the run-specific merchant and expense in the register. The peer saw their own account before opening the exact links from the owner's ledger; a blank list was not accepted as a denial. This covers the browser ledger only, not importer consent or CSV, native token issuance, Android, restore or release approval.

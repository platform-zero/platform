# Generated Planka private board

## Direct Web

[Selection](stack-direct.json), Debian SHA-256 `c19a7bba7b23f16c87155442b81875afdccfe7f688893aa9be07ad8ba369b052`. Native login on `https://planka.p0.home.arpa`, verified TLS, no Keycloak or gateway. Only the exact existing disposable notice was accepted. The setup administrator was not the scored actor.

| Fresh site (`planka-auth.O6P7QcsU`) | Ready | Board | Card | Destination | Outsider board/card | Exit |
|---|---:|---|---|---|---|---:|
| 1 | 32 s | `1927674487533208582` | `1927674501391189010` | `1927674487952638987` | 404/404 | 0 |
| 2 | 36 s | `1927674856556463110` | `1927674870674490386` | `1927674856917173259` | 404/404 | 0 |

On both sites an ordinary editor created, commented on, and moved the card. A distinct Viewer opened the exact card and read back the comment and destination. An authenticated board user without membership was independently refused. Both sites and disposable credentials were removed. Bundle bindings passed. Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/planka/run.py IMAGE PRIVATE_SSD_SCRATCH`.

## SSO Web

[Selection](stack-sso.json), Debian SHA-256 `18a2cfe33fb714aea63e3ebf4f5141b30f70a3992c8ecc6f7d435e1738cffa9c`. PLANKA Community 2.2.1 is modified at runtime by the private Platform Zero sign-in extension; it does not use any Pro/Enterprise code. The pinned edition removed built-in SSO. The extension uses `planka-web`, exact `/p0/board/callback`, verified issuer TLS, S256, state and nonce, and the bundled `jsonwebtoken` RS256 verification. A read-only database binding maps `(issuer, sub)` to a commissioned active native ID; no email matching, signup, gateway header, or fallback password. The app owns sessions, board membership, and the exact disposable notice acceptance. The setup administrator admitted the users to the board but did not write the scored card.

| Fresh site (`native-logout.IU4GraEL`) | Ready | Board | Card | Destination | Outsider board/card | Exit |
|---|---:|---|---|---|---|---:|
| 1 | 73 s | `1927691566252557320` | `1927691647143904275` | `1927691566495826957` | 404/404 | 0 |
| 2 | 79 s | `1927692429515817992` | `1927692509174039571` | `1927692429792642061` | 404/404 | 0 |

Both ordinary editors created, commented on and moved the card. Separate Viewers read the comment and destination. An unbound issuer actor and the disabled password endpoint got 403. The editor's native logout revoked the app session without ending the issuer session; warm SSO returned the same native ID and card with callback 302 and no password POST. Issuer logout alone left the native session usable; a separate native logout removed it and re-entry prompted for issuer credentials. Both VMs and browser profiles were removed. Run the direct command with `--sso`.

Receipts: `/mnt/media/p0-qualification-scratch/planka-auth.O6P7QcsU/`. The `oidc.XpB57yrE`, `payload.wp3ifdFy`, `native-hook.48BqTyaQ`, `bounded-diag.7gyIn6Gx`, `browser-reason.Eb2pAB81`, `response-reason.zXeh3rcU`, and `site-flow.mxPTzXhE` pilots are not passes. Template packaging, PostgreSQL table naming, the exact notice check, and browser-native logout were corrected before the scored runs. No federation, paid edition, mobile workflow, migration, or revocation of other active sessions is claimed. The [historical board test](README.md) remains separate.

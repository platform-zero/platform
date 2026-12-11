# Forgejo: generated authentication stacks

## SSO browser receipts

[SSO selection](stack-sso.json), Debian image SHA-256 `bb69de58e26e17db0dbc377b8ddf72e623879e0c72d6fec0752df630a9806624`. Forgejo 17.0.1 used its native confidential `forgejo-web` OpenID Connect client, S256 and `/user/oauth2/p0/callback`. The private token and UserInfo requests use the site issuer over verified HTTPS. The pinned Goth code checks issuer, audience, expiry and matching UserInfo subject; this is a server-side code exchange, not an independent JWS-verification test. Forgejo names the native account from the issuer `sub`. Internal sign-in, Basic authentication and account linking are disabled. The `developers` group permits sign-in but does not grant repository access.

| Receipt | Ready | Private repository / issue | Returning collaborator subject | Native ID | Exit |
|---|---:|---|---|---:|---:|
| `site.NIX2rukS` | 77 s | `handover-744803bc2232` / #1 | `86d131c4-fa10-4f46-ac2a-69a59d5092e8` | 3 | 0 |
| `site.v8Fwsnds` | 77 s | `handover-3a7994fd6630` / #1 | `9bbbb0f2-5cdb-477f-bb1c-7711e2b8e104` | 3 | 0 |

On each independent site the owner reloaded the issue and saw the collaborator's exact comment and author. A third signed-in Forgejo user got 404 on both private URLs. A fourth, mail-verified issuer user outside `developers` saw the stock **Account is suspended** response to the callback and could not enter account settings. That denial is not an HTTP 403: the refusal page returned 200.

The returning collaborator signed in at the account console, then opened a cold Forgejo session without another password. The settings username matched the commissioned issuer subject, and the reopened issue still contained the original comment. A read-only guest query saw two distinct login timestamps on the same non-admin row for that subject and authentication source. ID 3 is local to each database. Issuer logout left the Forgejo session usable; after the shipped Forgejo sign-out, reopening the private issue required a fresh issuer challenge.

Receipts are `site.log` and `site.exit` under `/mnt/media/p0-qualification-scratch/forgejo-auth.XyiOuchn/sso.IZ8IYpTi/`. Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/forgejo/run.py --sso IMAGE PRIVATE_SSD_SCRATCH` once per fresh site. The original `site.T2SrisHa` failed the native-ID witness and is not counted. The passing driver did not acquire an API token or change API access to obtain the ID. Disposable site disks and browser profiles were removed.

## Direct browser receipts

[Direct selection](stack-direct.json), Debian image SHA-256 `5dfc9fc41dca95e8f6bac64d4ad11dc504955a9dc7444fe616ece04266dc5292`. The generated stack contains Forgejo r5, PostgreSQL and Caddy. Neither Keycloak nor its gateway is installed. The disposable profile requires `FORGEJO1` commissioning. The three people are ordinary Forgejo accounts, not the bootstrap administrator.

Two fresh sites used the stock Web UI with verified HTTPS. Each person changed their own initial password. `fjowner` created a private repository, added `fjcollab`, and opened issue #1. The collaborator found the issue from the list and posted a comment. The owner reloaded and read the exact comment attributed to `fjcollab`. The separately signed-in `fjvisitor` was denied both the repository and the issue.

| Receipt | Ready | Repository | Visitor repository / issue | Exit |
|---|---:|---|---|---:|
| `site.Ogx2pLaC` | 33 s | `handover-7213205af36f` | 404 / 404 | 0 |
| `site.38coHqA1` | 31 s | `handover-61a6291c58c4` | 404 / 404 | 0 |

Receipts: `site.log` and `site.exit` under `/mnt/media/p0-qualification-scratch/forgejo-auth.XyiOuchn/native.0GL5Wjbg/`. Reproduce with `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/forgejo/run.py --direct IMAGE PRIVATE_SSD_SCRATCH`, once per fresh site. The pilot in `../direct/site.YaDFCH6y` is excluded: the empty policy list did not require enrollment. The passing image explicitly requires the native roster, and the driver reaches only the Caddy listener on `forgejo-web`.

Both modes qualify browser issue collaboration only. Git transport, runners, Android, recovery and full-release approval are outside this pair.

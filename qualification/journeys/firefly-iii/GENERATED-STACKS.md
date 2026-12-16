# Firefly III: generated finance stacks

## Fresh Debian importer checks (16 December 2026)

In the private PostgreSQL `human11` diagnostic the first submission screen showed both a created withdrawal and an HTTP 500. The ledger readback succeeded. This is **not** evidence of a clean import or of a failed ledger write. Never resubmit an uncertain job. `human12` on the same image showed a single successful withdrawal without the visible error. Neither run used the changes described below.

The pinned 2.3.5 UI polls status while the application saves the job. Its local disk writes in place with an exclusive lock, but readers do not take a matching lock. A concurrent synthetic control with the packaged PHP CLI, the rendered repository and a minimal local storage adapter reproduced empty/partial reads during 80 writes. This is a demonstrated race, not proof that a particular failed request in `human11` hit it. Fresh Debian packaging now preserves the owner check and job format but serializes stale-instance checks and uses a private, synchronized file and same-directory rename for publication. It does not make the ledger transaction and the importer job one transaction.

Run `php image/tests/test-importer-job.php` with `pcntl` as a non-root user in private scratch (use an absolute script path outside the checkout). The test uses synthetic job data, not credentials or an existing importer store. `node --test qualification/journeys/firefly-iii/test-ledger.cjs` checks the one-click browser guard: require one matching start receipt, a completed status response, no pending polls and no conflicting failure before accepting the independent readback. The stock UI schedules more polls before processing its current answer. The driver observes these without initiating any requests or repeating Start. A distinct duplicate-detection job is allowed only after the first succeeds.

A separate isolated Chromium control used the shipped polling logic with a synthetic page and in-memory responses. It accepted a completed job and a delayed final poll, and refused both a trailing HTTP 500 and a different job identifier. Each case issued one start. On a fresh private `human14` site the stronger browser checks also passed against the actual importer: checkpoint 07 showed one EUR 4.56 withdrawal with no visible submission error. That image still contained the old writer. Neither result proves the new job-file writer in a rebuilt guest.

## Qualified SSO pair evidence

[SSO selection](stack-sso.json), Debian SHA-256 `93ad89fc299c603894ef89a7678a3c097a0a5716f40f61324b4388a0e8c2148a`. The corresponding [direct ledger](#direct-ledger-receipts) and [direct importer](#repeated-file-importer-receipts) receipts use the issuer-free direct image, not this one.

Each receipt below is `site.log` plus `site.exit` under `/mnt/media/p0-qualification-scratch/firefly-auth.jfg9dWEF/signout.9Hzng6gn/`. Four separate fresh sites, all exit 0. Writable site and browser scratch was removed. Reproduce each case twice with `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/firefly-iii/run.py --sso [--importer] IMAGE PRIVATE_SSD_SCRATCH`. `--sso` selects the generated three-person `FINANCESSO1` fixture; omitting both mode flags selects the older roster, not this test.

| Case | Receipt | Ready | Independent readback |
|---|---|---:|---|
| Ledger | `ledger.PeHe872u` | 126 s | Household `db7e6af68172`, €87.66, same wallet 7 / transaction 2 after return. |
| Ledger | `ledger.9nZ9uCeh` | 126 s | Household `24c8b9393e8b`, same checks on independent site-local records. |
| Importer | `importer.Bx6m8P44` | 125 s | Jobs `55ff6d68-8170-4af4-a54c-587d26e7b464` and `a9875066-4b89-41fe-b42c-e87cb3f8c164`: one €4.56 withdrawal, €95.44 remaining. |
| Importer | `importer.noTnKUox` | 126 s | Jobs `de11a2ac-7af0-4f46-abe5-a4de1a5f1629` and `d1d5d9b8-b473-4a30-b1ee-5a9fba3dddfb`: same outcome on a separate site. |

`ledgerwriter` and `ledgerpeer` are ordinary admitted members with separate administrations. The returning member signed in at the account console, matched the commissioned issuer subject, then opened a cold ledger without a second password and read back the original wallet and expense. The admitted peer got 404 on both records. The separately enrolled and mail-verified `ledgerdenied` user belonged to no finance group and got 403 on **each application's own callback**. The importer used its own OIDC client and the member's distinct Passport consent. The authenticated peer got 404 on the job, wallet and transaction. Repeating identical CSV content in two jobs left the original transaction and balance unchanged.

Both logout orders were exercised. Ending the issuer session first left the ledger proxy cookie in the browser until finance sign-out. Starting finance sign-out at the importer with both applications live cleared both application and proxy cookies before the issuer's separate confirmation. Reopening the exact protected resources then required issuer sign-in. This checks browser sign-out, not server-side revocation of all Passport grants.

Earlier candidates are not pooled into this pass. `sso-controls.ExkDKrmy` exposed an ordered preference subset missing on the generated SSO route. `sso-final.ohSrJGS8` passed ledger and import, but missed the importer logout hop. The final ingress preserves each proxy's sign-out and pins only its sign-out response destination; it does not enable arbitrary cross-host redirects. The ledger client's post-logout return is exact. The first importer run on the final image (`importer.s2pkdf55`) timed out in the confirmation UI and is excluded.

## SSO browser workflows

[Selection](stack-sso.json): one finance root, `v3/firefly-iii/r5`, and build-time `authMode: sso`. The ledger and manual-file importer have distinct confidential OIDC clients and `/oauth2/callback` endpoints on their respective HTTPS origins. Importer access to the ledger additionally requires the member's consent to the commissioned public Passport client, using S256 and the importer's `/callback`. It is not a shared API token or an independent direct login.

Earlier workflow-only Debian image SHA-256: `3016455082c24bcd643758a2e827481622a3056ced0f9d0e8648c9ab66ff035b`. Receipts below are under `/mnt/media/p0-qualification-scratch/firefly-auth.jfg9dWEF/token-build.OQrNZm9i/` (`.log` and `.exit` for each stem). Each invocation used a new writable site disk, the real web UIs, and a disposable Chromium trust store. All four exited 0.

| Workflow | Receipt | Ready | Evidence |
|---|---|---:|---|
| Ledger | `firefly-final-ledger.lD1c0Tms` | 117 s | Household `1a6b7189287d`; €100.00 opening balance, €12.34 expense, €87.66 on fresh sign-in. Peer wallet/transaction 404/404. |
| Ledger | `firefly-final-ledger.mW2gBkyV` | 123 s | Household `eab9447c86cb`; same amount and balance checks; peer 404/404. |
| Importer | `firefly-confirm.UV99cA6M` | 125 s | Job `941f31a5-ff95-43a0-82a8-47a0e3f91634`; CSV groceries `25d20ef1473b`; €4.56 withdrawal, €95.44 left. Peer job/wallet/transaction 404/404/404. |
| Importer | `firefly-confirm.erNrG9At` | 123 s | Job `282b33a7-642e-426b-8fb9-b46c85bb5663`; CSV groceries `1495df717ea8`; same amount, balance and denial checks. |

The importer actor was `ledgerpeer`, not the commissioning administrator. Both people entered their own ledgers, then opened a cold importer with a warm issuer. The driver observed both S256 requests, both distinct successful callbacks, native consent and no new password POST. Only the importer submitted the synthetic CSV. A fresh ledger sign-in found exactly one matching transaction; each site's independently assigned account `/accounts/show/4` and transaction `/transactions/show/2` survived the peer denials unchanged. The coincident numeric IDs are local to separate sites.

### Fixes and exclusions

- The first generated image reached the real ledger but Passport's authorization controller could not use Firefly's remote guard as a Laravel `StatefulGuard`. The generated SSO provider supplies a read-only view of the authenticated member **only to that controller** and checks that the same member completes pending consent. It does not create a session or grant access by ID. The schema-1 provider is unchanged.
- After consent worked, the pinned importer 2.3.5 callback treated a missing `refresh_token` as an error. The public client is authorization-code-only. The generated importer keeps the bounded access token, does not retain a refresh token, and must reauthorize on expiry. The observer identified the missing field without exporting the response body.
- The pinned conversion UI can schedule multiple redirects after concurrent status polls. The driver waits for the exact submission document and its rendered controls. It does not start conversion twice or submit through an API. Timeouts and HTTP 500 runs are excluded, as are passes on earlier images.

Reproduce separately: `python3 -B qualification/journeys/firefly-iii/run.py [--importer] IMAGE PRIVATE_SSD_SCRATCH` with `/usr/sbin` on `PATH`; omit `--importer` for the ledger. The initial importer receipts cover one submission. The separate repeated-file receipts below exercise content-based duplicate detection. Neither case covers bank connections, background imports, recovery, or full-release approval.

## Direct

[Direct selection](stack-direct.json), Debian image SHA-256 `14c73be05c18b16e1a07fdd39e5b326bc314a2225856748486ae4873b6800d66`. Its only fragments are Postgres, Caddy and Firefly r5. `--finance-native-roster ledgerwriter ledgerpeer` commissions two ordinary native members with separate administrations. Neither is the global owner. No Keycloak, edge authentication gateway, finance SSO proxies or mailbox is installed. Both browsers use verified HTTPS. Each new browser context signs in at the native Firefly form. The importer uses the member’s Passport S256 grant and binds jobs to the native account ID, not an email or a caller-supplied identity header.

### Direct ledger receipts

Each row is a fresh Debian site; receipts are `site.log` and `site.exit` beneath `/mnt/media/p0-qualification-scratch/firefly-auth.jfg9dWEF/native-prefs.zlBHZWTb/`. Both exited 0.

| Receipt | Ready | Wallet | Independent readback and denial |
|---|---:|---|---|
| `ledger.rygRivD6` | 67 s | `Household e2c0494b8cef` | €100.00 − €12.34 = €87.66; peer got 404 on `/accounts/show/7` and `/transactions/show/2`; unchanged owner readback. |
| `ledger.KMW2cwrc` | 65 s | `Household 3d66b52bc392` | Same balance and denials on independently assigned site-local IDs 7 and 2. |

The first direct image reached native login but did not pass the ledger readback. The pinned UI can request only the subset of preferences missing from its cache: `/api/v1/preferences-list/viewRange,darkMode,convert_to_primary` returned 403, preventing the stock client from requesting the accounts. The final direct image allows only ordered subsets of the six reviewed names on the existing cookie/CSRF GET path. Bearer requests still use the cookie-stripping Passport transport. No change to the scored SSO image.

### Repeated-file importer receipts

Each row is a separate fresh site (exit 0). The member selected content-based detection, mapped the same CSV twice, and submitted two distinct jobs. After the first import the ledger showed a €4.56 withdrawal. After the second job reported a duplicate, a fresh ledger login found exactly one matching withdrawal, the original transaction ID and €95.44. A separately authenticated peer received 404 on the first job, account and transaction; the owner’s records remained unchanged. Account 4 and transaction 2 are local IDs, not shared state between these sites.

| Mode | Receipt | First job | Repeat job |
|---|---|---|---|
| Direct | `duplicate.bTNxueAe` | `64e215ab-c4a7-4426-85ce-a95584f4d532` | `eef032de-3bfc-476e-96fd-de2e929ab85e` |
| Direct | `duplicate.VNMn2u7z` | `eb287923-4c4e-4e00-82a0-267cf54affa2` | `b84e5ea1-e310-472a-800a-00974835bf5f` |
| SSO | `duplicate.AOMrJzeP` | `47581434-c593-4e21-a281-5cc94dd62407` | `bd15b3d4-a70b-41f4-a446-0230606f2ac2` |
| SSO | `duplicate.GcxLbe2C` | `c4710018-d919-4843-8bc3-68ab7c5678a4` | `36656d9d-a4c1-4eda-b13f-e6dac988bbb4` |

Direct receipts are in the direct image directory above; SSO receipts are in `token-build.OQrNZm9i/`. Reproduce with `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/firefly-iii/run.py [--direct] [--importer] IMAGE PRIVATE_SSD_SCRATCH` (one new site per invocation). Omit `--direct` for SSO. This file-case result is not a general idempotency guarantee.

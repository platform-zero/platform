# Wiki.js handbook browser case — implementation and limits

> **Historical record (through `c4326ad`).** The UI cases and commands below are retired. For current checks, see [the qualification README](../README.md).

**Qualification requires an uninterrupted appliance invocation and independent receipt review.** The case is declared in the v2 manifest's `applianceCases` section and dispatched by the existing scoped browser gate. It does not enter the historical whole-trial activation suite. The checked-in Playwright phase body is `runners/guest_wikijs_phase.cjs`. Separate modules handle stock login forms, durable one-use intents, and wiki content. They do not start a VM, accept a site URL or take operator credentials.

- On INSTALL only, A first creates a neutral home page using the stock visual editor under its own `home` intent. No search hint, procedure link, title or excerpt is on that page. On all boots A checks the original home text and absence of links; later phases cannot create it.
- Member A selects the stock visual editor and publishes a procedure under `handbook/`. Member B starts in a separate context at `/` with only a phrase from its short description (the stock DB engine searches titles/descriptions), selects the one rendered result, and changes an instruction. No content is written via SQL or a test-issued GraphQL request.
- Both read the edited text and the stock History view. The comparison uses the page ID and update timestamp of the live version, the archived version ID/date, original author names, and the published page metadata. History data is observed from the navigation and the UI's own query; only a digest is returned. Reboot/restore may read, not enroll, redeem or edit.
- Nonmember admission requires an issuer authorization with S256, a state-bound code return, the specific Wiki.js membership 403 and no Wiki.js JWT. In the same context, the discovery entry must lead to login and the known page must be 403 without protected text. This is **not** a denial from inside a wiki session. An additional untouched anonymous context gets its own denial check.
- An opt-in V3 fresh-site [commissioning policy](../../image/commissioning.md) now defines the three ordinary test actors, in addition to (not instead of) the owner. Verification is not set by policy. Each has a separate read-only mailbox and must redeem real private mail on first use. The host must admit the original subject, recipient, private mail CA/leaf and one message before returning a link to the same browser. `guest_owner_mail.py` checks the wiki recipient/client binding separately from the owner/account-console binding.

## Qualified appliance result

Board attempt **3** at `81869eb2c9fcd0849bc7618d9ae13c4007df682d` passed independent review for `wikijs--workflow--web--browser` on the pinned 40-entry image `fa5b4614b8739382f5cb32f5202140d5403d32c9b91043afab1fff8e1e0a3e8f`. Its own fresh INSTALL exercised original three-person first use, neutral home, publish/discover/edit, original author history, nonmember and anonymous refusal. No-policy reboot and independent encrypted restore retained the original handbook witness, with stopped-source fencing, settled native initializers, clean shutdown, offline fsck and unchanged source disk/release image. The pinned offline reviewer linked the following phase receipts from that one invocation:

| Phase | SHA-256 |
|---|---|
| INSTALL | `5a9f7ffb161ad582763eb44faaf89c29435c5739a450d3874e3734fbd0c51955` |
| No-policy reboot | `eb316596c7011635cb74abe8393cf6f7a617950daf57548389cd720ebd39617a` |
| Independent RESTORE | `a69f59a692ff9425061dcc64e3a91c63835f340fef0451c5810dcc8f963c762b` |

Only this scoped handbook case and image are qualified. No prior INSTALL was reused. Later roster changes, other services and Android do not inherit this result.

## Scoped notice-free recovery regression — PASS

`release/p0-qual-wikijs.json` keeps the private issuer, gateway, mail and database dependencies for the three handbook actors. The canonical compiler produced 18 services, 10 initializers and nine pinned OCI archives from eight fragments. Neither Planka nor qBittorrent is selected. `site-policy.list` contains only `owner-email` and `owner-login`; the separate `site-wiki-templates` contains the realm, identity runtime, mail seed and mail users templates. Read-only QCOW2 SHA-256 `0265cc3e8d51945efe6b1befdf06edc76d8fbad27f87572724e5e935547de8f1` passed `qemu-img check`. The existing v2 path accepts `--no-product-notices` only for this exact scoped image and checks the immutable service, initializer, image and roster template files. No-effects testing admitted the scoped image and refused the full image in that mode before allocating a site or recovery key. On a fresh site it retains explicit nonacceptance and the same private V3 handbook actors; the previously qualified full image still needs its own notice inputs. Admission alone is not a browser or recovery pass.

The fresh `aa68ecc` run completed INSTALL, no-policy reboot and independent encrypted RESTORE with the site-specific first-start `age` key in a separate host recovery store. The independent Wiki.js reviewer checked the original handbook, authorship, search and refusals, the linked provisioning and phase receipts, initializer settlement, clean shutdown/fsck, and unchanged image and stopped source. No earlier INSTALL was reused. Receipt SHA-256: INSTALL `9c43781f6f018bcbdbc0b47f33d31da569d1b49dad199ad6199e79be5cc869c3`, reboot `ca480bcf39cc0e1a15da976d6933b6cc62f438aaeb5f53aab358ac20d3335d27`, RESTORE `dd0b0a515ed94c627c2ea8c7609119dcf74c0041e857b52e3b6c4f597cbbd6c6`. This qualifies the scoped handbook workflow only; no full-image or physical-host-loss claim.

## First appliance invocation — STOP, not qualified

One no-effects-admitted invocation on the read-only `4443c9f0…` image booted one fresh no-NIC site. The external Chromium witness admitted the private TLS endpoints, opened the first actor's private mailbox, reached native password change and TOTP setup, and recorded the original enrollment seed under private custody. Its last bounded host stage was **`member-a-enroll`**. There is no verification redemption intent, home/procedure write intent, INSTALL result, reboot check or RESTORE result. The record does **not** say whether Keycloak accepted the TOTP submission or issued a message. No resend, credential retry, site reuse or second VM was performed.

The v2 runner exited 1 on first use; independent review refused qualification. After QEMU exited, a read-only check under a disk lease returned `e2fsck -fn` exit 0, and all 52 selected initializer pairs contained the original release identities. The release image SHA-256 was unchanged. These are native observations on the stopped INSTALL disk, not browser or restore evidence.

Local case: `/mnt/media/p0-wq.kpbuYjYu/case/` (do not resume). The original public source closure `1ffdf7780c88657add6cf719cfe7c3190b91ef45e0474090683f372e3bc022d2` is retained separately from the site. The follow-up host code observes the status class of the single TOTP POST and the verification-page location, heading and recipient separately. It allows time for Keycloak to update browser history, without changing the required issuer, client or action and without a second POST. All nine isolated browser controls passed, including both a delayed same-document history update after one 2xx POST and a redirect after one 3xx POST. Post-change `check-appliance-browser-case --no-effects` admitted the runner without creating a case directory. Neither check establishes what happened on the stopped site. The next live test must start from a fresh site, not that actor's uncertain enrollment.

## Pre-qualification candidate — component passed, appliance receipts still required at that stage

A fresh, loopback-only native fixture using the selected Wiki.js, PostgreSQL, Keycloak, Caddy and Stalwart images completed the stock three-actor browser workflow with private email redemption, phrase-only discovery, one edit, matching history, nonmember refusal and anonymous denial. The runtime can truncate **only the derived `pageTree`**, as required by the pinned navigation rebuild job. The browser distinguishes the literal stock login icon class from protected text. Ten synthetic controls passed separately. This was neither a VM run nor a cold restore. The canonical rebuild (read-only `fa5b4614b8739382f5cb32f5202140d5403d32c9b91043afab1fff8e1e0a3e8f`) passed `qemu-img check`; its non-image bundle matched the component candidate. Only that image is admitted for the next invocation.

## Second appliance invocation — INSTALL linked, REBOOT stopped

Board attempt 2 (`b54cf85`) linked INSTALL: all three first uses, neutral home, the two-member procedure and history, both denials, native settlement, clean shutdown and fsck. The no-policy reboot reached the relay and read-only phase intent; its last bounded operation was `member-a-otp`. That was a request to custody, not evidence of an OTP POST, an accepted code, a committed callback, or an existing home. Member B was not entered. There is no reboot or restore result; the independent reviewer refused qualification. The site must not be resumed.

The old recovery driver asked for the short-lived OTP before the issuer form was ready, and sampled URL/cookies after callback headers without waiting for the landing document. Also, the first home read navigated again instead of inspecting the landing. The synthetic controls distinguish these timing windows; they do **not** determine which, if any, stopped attempt 2. The recovery driver now admits the visible OTP field and exact issuer document/action **before** requesting the code, rechecks them at submit, and allows one POST only. It observes the POST status class and state-bound callback separately from the member's redirected 200 document, DOM commit and wiki cookie. A reads the search UI, title, exact unlinked neutral body on that same landing. A missing step stops the phase; waits do not repeat a navigation or submit.

The updated three-phase component uses the actual browser worker, one new disposable site, new processes/contexts for each browser phase, the original three actors, and unchanged stock services throughout. Only INSTALL receives commissioning secrets. The two later phases require the original history pin; neither can enroll, redeem, or mutate content. All three component phases passed. The synthetic suite passed 10 tests (including delayed OTP readiness, delayed return commit, refused OTP action, OTP re-prompt with no retry, absent JWT and changed home). Three host custody/diagnostic controls passed. This exercises the browser's reboot/restore **paths**, not a boot, a disk restore, or an appliance receipt.

## Run the isolated controls

```sh
# From repository root, as the unprivileged test owner; local pinned tools only.
image/tests/run-wikijs-content.sh /absolute/path/to/node_modules/playwright /usr/lib/chromium/chromium
python3 -B -m unittest discover -s qualification/runners -p test_wikijs_appliance.py
# Heavy: coordinator component slot only, unprivileged owner, pinned public bundle.
image/tests/private-browser-wikijs/run-component.sh /absolute/path/to/candidate/bundle /absolute/path/to/node_modules/playwright
node --test image/tests/test-wikijs-auth.cjs
python3 -B -m unittest discover -s qualification/runners -p test_guest_owner_mail.py
image/tests/test-site-commission.sh
image/tests/test-owner-access.sh
```

The browser/contract controls run the installed Chromium in a loopback-only namespace against **synthetic** HTTPS pages, including a synthetic issuer. They cover visibility, search ambiguity, repeated write refusal, form transitions, missing home, callback rejection, disclosure despite HTTP 403 and revision drift. They are not a live Keycloak session, real email verification, VM or independent disk recovery. The 40-entry roster-capable image built with SHA-256 `4443c9f015918fb252cb070c681c71a1a3ba13d7f39156beb0fb6aad3c50c7d0`; `qemu-img check` and 254 compiled input bindings passed. Image construction alone is not a browser result.

## Fresh-site discovery and scoped invocation

Wiki.js 2.5.317's `server/controllers/common.js` renders `welcome` when `home` is absent. The stock `client/components/welcome.vue` contains **Create Home Page** and **Administration**, with neither `nav-header` nor `search-results`. Creating `handbook/shift-log` would not create `home`. The driver therefore stops before publishing when the start page has no search. A synthetic searchable start page tests the selectors; it does not solve the product prerequisite.

The neutral home-page write was approved. `guest_wikijs_driver.cjs` runs outside Debian behind the no-NIC TLS relay. The case exports only the initial passwords for the three explicitly commissioned human logins and their individual IMAPS reader passwords, once, and checks the original subjects, policy, site and CA/leaf pins on later boots. The owner, SMTP sender, setup admin and service credentials never go to Playwright. A per-hop guard admits one journaled page mutation at a time and none on reboot/restore.

Use `check-appliance-browser-case` and then `execute-appliance-browser-case` with case key `wikijs--workflow--web--browser` and the [scoped CLI contract](appliance-playwright.md). The scoped gate requires the **current candidate** digest above, not the stopped first invocation's image. Use a new private parent, not an existing site or a prior output. Only an uninterrupted run with stopped-source fencing, independently decrypted byte-exact restore, ACPI shutdown, offline fsck and unchanged release/source can publish all three results. Review them separately with `python3 qualification/scripts/review-wikijs-appliance.py NEW_CASE_DIR IMAGE`. A stop is not a receipt and is not resumable.

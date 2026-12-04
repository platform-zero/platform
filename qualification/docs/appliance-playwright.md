# Running the first appliance-backed Playwright case

> **Historical record (through `c4326ad`).** The UI cases and commands below are retired. For current checks, see [the qualification README](../README.md).

`keycloak--workflow--web--browser` is selectable in the v2 executor for the **local Debian appliance**. This is a scoped two-phase invocation, not a C1 generation, historical QClient, or a whole-trial/activation receipt. The existing `execute-qualified` and portable OpenBao gates are unchanged. The same command also admits the [SearXNG browser case](appliance-searxng.md) with a separate search oracle. The other 24 browser cases are not admitted.

The selector reads the actual `cases/manifest.json` row, checks its two assertion sets against `CompletionRequirements`, and invokes its declared `scripts/qualified-runner.py` and `runners/keycloak-browser.py`. The shared runner rechecks the manifest and selected executable/helper hashes. The adapter uses the pinned host VM transport and strictly selects the stock Personal Info DOM plus separate anonymous-context denial. A redirect, token, UserInfo response or basic Keycloak lifecycle record cannot satisfy the case. It does not capture the screen. `auth.datamancy.net` is the manifest selector, **not** a destination: only `https://auth.p0.home.arpa/` with the commissioned `labowner` is used. Other case keys, weaker phases, alternate issuer/owner inputs and arbitrary runner commands are not accepted.

Live lifecycle runs require `P0_SITE_RECOVERY_STORE` to name a separate, existing owner-only (`0700`) directory. Only the live launcher provisions an identity; `--no-effects` does not create one. See [cold site recovery](../../image/cold-recovery.md#planned-recovery-key-at-first-site-start).

## Read-only receipt index

For a completed first-start Keycloak or SearXNG case, `python3 -IB qualification/scripts/index-owner-appliance-receipts.py CASE EXPECTED_IMAGE_SHA256` lists linked phase, recovery binding and witness digests. It uses the matching case manifest, rejects stopped or unlinked cases, and does not open the archive, image, site disks or key store. It is not a pass command. A separate reviewer still checks the matching source closure, disk and image bytes, and the original assertions.

## Non-effectful admission

Use Java 21 outside the appliance. From the product checkout:

```bash
(cd qualification && ./gradlew --offline installDist)
cli=qualification/build/install/p0-v3-acceptance/bin/p0-v3-acceptance
"$cli" check-appliance-browser-case qualification/cases/manifest.json \
  keycloak--workflow--web--browser "$release_qcow2" "$release_sha256" \
  "$new_case_dir" "$chromium_elf" "$chromium_sha256" "$playwright_dir" \
  "$public_disposable_notice" --no-effects
```

Paths to artifacts and the new directory must be canonical and absolute. Supply independently known release and Chromium hashes, the pinned Playwright 1.58.2 `node_modules/playwright` with matching sibling `playwright-core`, and a **nonexistent** case directory beneath a short, owned mode-0700 parent. Use a local filesystem supporting exclusive leases and `O_TMPFILE`. Admission requires three whole site disks plus 1 GiB of free space. New blank sites for the exact scoped Keycloak/Forgejo, SearXNG and Seafile images use 16, 24 and 32 GiB respectively; other images keep the existing 52 GiB default (56 for Seafile). A smaller site is not a partial backup: the encrypted archive and independent restore still cover every byte. Existing sites are never resized. Admission checks source, client and image bytes; it allocates no site, starts no browser/VM and issues no result.

## Execution boundary

For an authorized disposable run on a selection requiring product notices, change `check-appliance-browser-case` to `execute-appliance-browser-case` and `--no-effects` to `--accept-disposable-qbt-notice` only when the operator has accepted that notice. For a scoped Keycloak or SearXNG image with no required product notices, use `-` instead of the notice path in both modes and use `--no-product-notices` for execution. This mode reads back `site-policy.list` from the exact read-only canonical FAT/UEFI image before allocating a site (`qemu-img`, `sfdisk`, `mcopy` and `unsquashfs` required); it refuses any policy other than owner login and email. Missing host readback executables report only their fixed tool name (for example `required host media tool unavailable: mcopy`). Install the standard host packages; do not override the gate's clean PATH to make a pass. It records explicit nonacceptance, not invented terms. The outer local owner creates and fsyncs an exclusive intent before provisioning the new no-NIC site. There is no argument for an existing site, result, operator credential or issuer. The private `vm/` subdirectory holds the original disposable credentials and disks: **do not archive that directory as public evidence**.

- **INSTALL:** password change and TOTP through the real browser, native S256 exchange, original UserInfo, rendered original profile, anonymous denial. Publish `install-result.json` only after checked UI evidence, initializer settlement, clean power-off and offline filesystem check.
- **Reboot:** same site and credentials, no policy injection or new enrollment; necessary continuity check, not a third counted phase.
- **RESTORE:** encrypted cold backup; independent, byte-exact restoration. Hold an exclusive kernel lease on the stopped original for the restored guest's lifetime. Boot only the restored site without policy, require the saved initializer completions to be skipped, and repeat the real owner/denied UI checks. The result binds the original INSTALL result, site identity commitment and cold-source digest. Lost acknowledgements, a changed source, a broken lease or an incomplete UI cannot be resumed or converted to a pass.

## Scoped six-fragment result

**PASS — INSTALL, no-policy reboot, independent encrypted RESTORE.** The canonical `release/p0-qual-keycloak.json` selection shipped Caddy, Keycloak, the auth gateway, PostgreSQL, OpenSearch and Valkey (12 services, six initializers). The read-only QCOW2 SHA-256 was `987daa6b48719b56c13e30df3402e296e4a811eb94cbf8a6234b43aa8e288bba`. This is not a 40-entry image result.

On one fresh site the stock account console required a password change and TOTP enrollment. All phases verified the original signed-in Personal Info and anonymous refusal. The reboot and restored site received no commissioning policy; settlement, clean shutdown and offline filesystem checks passed. A separate read-only review linked all three receipts with the original source, image, runner and owner-only policy. No qBittorrent consent or Planka terms were used.

| Receipt | SHA-256 |
| --- | --- |
| INSTALL | `74931a86103e354ddf9e78b97e6aa7d5c78dfc26567db5dcc1c7c3d505bc3740` |
| No-policy reboot | `e7b92815dd3dc6dfbc891a97fbf0d56ada7d9e455c91659a4954f45d300caac5` |
| Independent RESTORE | `4f2f0bcde4c6da3dca71be54b45da5679f8197911d03238adba21c285cf3daf8` |

**First-start recovery-key regression (2026-12-02 AEDT): PASS on the same six-fragment QCOW2.** A fresh invocation with runner `8538d32` produced INSTALL `403db465276a49e630e37d9ca2bc062cc3cd1ba223230c0b804c0c960caa2a7c`, no-policy reboot `4c35592f9a41d4c7a50119004dad14e219b550e634fe221f8270cb802c717efd`, and independent RESTORE `c76eff203a449fc47148be7119ab13c9c600d649c52b7ae3a7b75d19d6599732`. Post-run review linked the recovery binding, assertions and browser witnesses with the frozen manifest and source closure, rehashed the image and stopped original disk, and checked the independent restored inode. No result from the earlier installation was reused.

The two earlier attempts were stopped before browser handoff: missing scoped Valkey inputs, then a witness that still demanded an unselected notice. Each fix was tested on a new site; neither stopped site was reopened.

## Qualified appliance result

**PASS: `keycloak--workflow--web--browser` — INSTALL, no-policy reboot, independent RESTORE.** The scoped runner (`f00a5e8`) and a separate read-only check of the three linked receipts both exited 0. This was one uninterrupted invocation against the read-only four-chain image built from `125904a`, SHA-256 `efe9193677e80ae2940e6530c07ad216982fced44c262d8e52e0a1444eb178f6`. No result from a component, an earlier VM or the original failed release was imported.

| Phase | Checked on the appliance | SHA-256 of outer receipt |
| --- | --- | --- |
| INSTALL | Original owner changed the commissioning password, enrolled native TOTP, used S256 and saw their own username/email in stock Personal Info. Original UserInfo matched; an untouched anonymous context could not read the identity. All 56 initializer receipts/states verified; ACPI unmount, power-off and offline fsck passed. | `faaf0481b5e64ed81869096d501aeeec49530f8380c98700d56d1d903f671c7a` |
| Reboot | No policy supplied. Original login, saved password and enrolled TOTP worked without new enrollment; profile and anonymous denial verified again. Prior initializer completions skipped, clean shutdown and fsck passed. | `2a3eee5eb627d79344ab5f6c87cbd4c6772f1d9ff279f4439fc0d7b972630960` |
| RESTORE | Authenticated age restore to a new independent, byte-exact disk. The stopped original was exclusively leased while the restored VM ran. The same sign-in, original profile, anonymous denial and prior initializer states verified without policy. Clean shutdown, fsck and unchanged source/release checks passed. | `2e56c7121f6921b557ab0a0bd3c5e32f1f8c877af2ce0931e6e56e9eb8eade2d` |

Local receipt directory: `/mnt/media/p0-kc-acpi.jRTOGrp3/case/` (`install-result.json`, `reboot-check.json`, `restore-result.json`). The exclusive `case-intent.json` hashes to `4406eb8feeb585bfcb7deae27f14ea4b56eb29d02267fd76c06717bd6d0dcea5`. Do not distribute `vm/`. This is the Keycloak result. Together with the [separate SearXNG pass](appliance-searxng.md#qualified-appliance-result), **2/26 appliance browser cases** are qualified, not the 42-product release. Android remains **0/22**. Grafana failed on the separate native commissioning run described below; the scoped Keycloak receipts do not override that finding.

### Earlier first-use result without INSTALL

On the `c3082d0` release (`ba25256b3196b2632dd83fb93d2dd5e7fe3d937443923403077f8bb63a8f64da`), the scoped runner reached the issuer, original owner handoff and relay. Chromium's strict first-use result bound to its original intent: password change, TOTP, TLS, original UserInfo and rendered owner profile, plus anonymous denial. About 21 minutes after that result, the lifecycle exited 1 with no `install-result.json`, reboot intent or restore intent. The old `no-checked-ui-result` label was the generic fallback when there was no browser failure-stage file; it **does not** mean the UI failed. The run retained no final initializer sample. Do not infer which of the 56 jobs was missing, or infer a clean filesystem check, from this result. The stopped site is not a retry target.

For subsequent runs, an actual settlement deadline reports `initializer-settlement-timeout` rather than a guessed UI failure. If available, its last post-relay sample names only a **1-based row in the immutable release `bundle/initializers.tsv`** and the first check not yet confirmed (`started`, `completed`, or `unit-state`; row 0 is preparation/plan). The sampled check need not be the root cause. It is diagnostic only and can neither settle the phase nor publish an INSTALL.

### Comparing two fresh appliance runs

Both runs used the same `3256d10` scoped executor, commissioned owner policy and browser assertions. Both produced a strict first-use browser result matching their own original intent, then stopped at `initializer-settlement-timeout`. Neither produced `install-result.json` or started reboot/RESTORE.

| Read-only release | Last validated initializer sample | What it establishes |
| --- | --- | --- |
| `c3082d0` (unchanged release, fresh diagnostic site) | Row 2, `bookstack-migrate`, `started` | The observer had confirmed row 1 but not the migration's valid start stamp. Its hard process prerequisites are MariaDB, the BookStack files initializer and Keycloak. It does not establish that MariaDB failed. |
| Four-chain scheduling experiment `125904a`, image `efe9193677e80ae2940e6530c07ad216982fced44c262d8e52e0a1444eb178f6` | Row 19, `huly-account-bootstrap`, `started` | The observer confirmed rows 1–18, including BookStack migration and the DoneTick actors initializer, in that traversal. It did not confirm the Huly bootstrap start stamp. The sample alone cannot identify a failed ancestor or distinguish a missing stamp from a rejected one. |

The experimental renderer added only `After=` ordering to the large graph. In the generated 209-unit graph the four chains were acyclic, with unchanged hard dependencies, service commands and 56 initializer identities. The experiment moved the last confirmed row but **did not fix INSTALL**. Do not promote it on that evidence or replay either site. Use a separate fresh commissioning observer to distinguish failed hard prerequisites from pending work; its results are not browser phase results.

On a **different fresh commissioning-only site** using that four-chain release, all 56 initializers completed, including Huly account bootstrap, at the final snapshot roughly 43 minutes into commissioned boot. The overall transaction was rejected: 78 daemons ready, Grafana failed, and no initializer had a hard dependency on Grafana. This was neither a browser INSTALL nor evidence about the final state of either stopped browser site.

The scoped host now gives successful browser first use, reboot and restore the remainder of the existing 3000-second boot window **or** 1200 seconds after the browser, whichever is longer. These windows overlap, not add. Previously a healthy UI at minute 14 truncated the boot observation at minute 34. This changes no native service timeout, initializer predicate, UI assertion, or recovery requirement. Browser failure and cancellation do not receive an extended wait.

The commissioning diagnostic also exceeded its **240-second ACPI shutdown deadline**; it did not establish a clean disk. On a new strict browser site using the overlapping boot window, the first-use UI produced its result, but the lifecycle stopped before INSTALL with `lifecycle-incomplete`, not `initializer-settlement-timeout`. That generic label does not identify the failing check. The scoped runner now reports the initializer marker before requesting shutdown and distinguishes ACPI timeout. It permits up to 900 seconds for a full guest to stop; the per-unit stop limits are unchanged. Terminating QEMU after a deadline still fails the phase; only a normal exit, unmount/power-off evidence and offline fsck can pass.

### Why Full-7 denied Personal Info

A separate **fresh Full-7 component import**, before any login, checked the original commissioned subject against the pinned Keycloak 26.8.1 database. The [read-only diagnostic](../../src/test/resources/actors/keycloak-account-role-readback.sql) distinguishes an assignment from a role definition or a console scope mapping. It follows group ancestry and composite roles. It returned no row for a different subject or login.

| Imported state | `account:view-profile` | `account:manage-account` |
| --- | --- | --- |
| Included in the realm's default role | yes | yes |
| Effectively assigned to this owner | **no** | **no** |
| In the console's explicit client role scope (including composites) | no | yes |

The imported owner does **not** hold the realm's default role. This agrees with the pinned `DefaultExportImportManager.createUser` import path: it calls `addUser` with automatic defaults disabled. A `defaultRoles` declaration on the client is not an owner grant. The stock `AccountRestService.account()` reads the authenticated user's profile and requires either role above; `updateAccount()` requires `manage-account`. The earlier 401 occurred at audience validation **before** that read-role check. Passing UserInfo, adjusting a selector, or forcing the audience would not establish an authorized profile read.

### Approved fresh-site policy: owner can read their own profile

The canonical full renderer now assigns **only** `account:view-profile` to the commissioned owner. The account console has that single explicit account-role scope, an access-token-only client-role mapper restricted to `account`, and the existing role-derived audience. The change does not add a realm default, a group grant, a new principal or a mapper on another application. The minimal selection without the custom console is unchanged. Only fresh imports use the new policy: no existing site is edited or re-imported on recovery.

On a fresh PostgreSQL / Keycloak 26.8.1 / Caddy component site, the exact newly compiled full-selection template was imported. The read-only SQL check found effective self-read, **no** `manage-account` or realm default assignment, and only the read role in the console's explicit scope. Chromium completed the password change, TOTP and S256 exchange. Stock Personal Info rendered the original username and email; UserInfo matched the original subject. A separate anonymous context showed the login form with no protected values. The console token had only audience `account` and only `account:view-profile`, with no realm roles. A single journaled no-change account update returned **403**. A later fresh browser sign-in against the same database again passed the strict UI/denial checks. The sole owner remained email-unverified.

These are component observations, not inherited results for a VM. Only the separate, linked appliance receipts above count toward the scoped browser case.

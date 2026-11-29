# Running the first appliance-backed Playwright case

`keycloak--workflow--web--browser` is selectable in the v2 executor for the **local Debian appliance**. This is a scoped two-phase invocation, not a C1 generation, historical QClient, or a whole-trial/activation receipt. The existing `execute-qualified` and portable OpenBao gates are unchanged. The other 25 selected browser cases are not admitted by this command.

The selector reads the actual `cases/manifest.json` row, checks its two assertion sets against `CompletionRequirements`, and invokes its declared `scripts/qualified-runner.py` and `runners/keycloak-browser.py`. The shared runner rechecks the manifest and selected executable/helper hashes. The adapter uses the pinned host VM transport and strictly selects the stock Personal Info DOM plus separate anonymous-context denial. A redirect, token, UserInfo response or basic Keycloak lifecycle record cannot satisfy the case. It does not capture the screen. `auth.datamancy.net` is the manifest selector, **not** a destination: only `https://auth.p0.home.arpa/` with the commissioned `labowner` is used. Other case keys, weaker phases, alternate issuer/owner inputs and arbitrary runner commands are not accepted.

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

Paths to artifacts and the new directory must be canonical and absolute. Supply independently known release and Chromium hashes, the pinned Playwright 1.58.2 `node_modules/playwright` with matching sibling `playwright-core`, and a **nonexistent** case directory beneath a short, owned mode-0700 parent. Use a local filesystem supporting exclusive leases and `O_TMPFILE` with space for the 52 GiB site, its logical encrypted archive and its independent restore (157 GiB conservative admission check). Admission checks source, client and image bytes; it allocates no site, starts no browser/VM and issues no result.

## Execution boundary

For an authorized disposable run only, change `check-appliance-browser-case` to `execute-appliance-browser-case` and `--no-effects` to `--accept-disposable-qbt-notice`. The outer local owner creates and fsyncs an exclusive intent before provisioning the new no-NIC site. There is no argument for an existing site, result, operator credential or issuer. The private `vm/` subdirectory holds the original disposable credentials and disks: **do not archive that directory as public evidence**.

- **INSTALL:** password change and TOTP through the real browser, native S256 exchange, original UserInfo, rendered original profile, anonymous denial. Publish `install-result.json` only after checked UI evidence, initializer settlement, clean power-off and offline filesystem check.
- **Reboot:** same site and credentials, no policy injection or new enrollment; necessary continuity check, not a third counted phase.
- **RESTORE:** encrypted cold backup; independent, byte-exact restoration. Hold an exclusive kernel lease on the stopped original for the restored guest's lifetime. Boot only the restored site without policy, require the saved initializer completions to be skipped, and repeat the real owner/denied UI checks. The result binds the original INSTALL result, site identity commitment and cold-source digest. Lost acknowledgements, a changed source, a broken lease or an incomplete UI cannot be resumed or converted to a pass.

**Status:** a fresh isolated Full-7 component run with the checked-in strict browser driver reached the original account page, then refused `profile-401`; first-use intent existed and no result was published. The original sole owner remained email-unverified. Prior component tracing identified the missing account audience under the selected authorization policy. Do not spend a full boot on the assumption that the new dispatch fixes that conflict. No appliance INSTALL/RESTORE pass is claimed. Android is unchanged.

### Why another login won't fix Personal Info

A separate **fresh Full-7 component import**, before any login, checked the original commissioned subject against the pinned Keycloak 26.8.1 database. The [read-only diagnostic](../../src/test/resources/actors/keycloak-account-role-readback.sql) distinguishes an assignment from a role definition or a console scope mapping. It follows group ancestry and composite roles. It returned no row for a different subject or login.

| Imported state | `account:view-profile` | `account:manage-account` |
| --- | --- | --- |
| Included in the realm's default role | yes | yes |
| Effectively assigned to this owner | **no** | **no** |
| In the console's explicit client role scope (including composites) | no | yes |

The imported owner does **not** hold the realm's default role. This agrees with the pinned `DefaultExportImportManager.createUser` import path: it calls `addUser` with automatic defaults disabled. A `defaultRoles` declaration on the client is not an owner grant. The stock `AccountRestService.account()` reads the authenticated user's profile and requires either role above; `updateAccount()` requires `manage-account`. The earlier 401 occurred at audience validation **before** that read-role check. Passing UserInfo, adjusting a selector, or forcing the audience would not establish an authorized profile read.

The open product decision is whether this owner should have native read access to their own account. If yes, review the owner's effective assignment **and** the console's scoped audience/role projection, without granting `manage-account` or attaching the realm default bundle. Then test the rendered fields, unchanged anonymous denial and absence of write authority on a new site. If no, retain the denial and choose a different browser workflow; do not weaken this case. No role, mapper or user was changed by the diagnostic.

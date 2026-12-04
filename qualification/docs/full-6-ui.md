# Full-6 browser and Android qualification

> Historical Full-6 observations. The counts, commands and outcomes below apply to that run, not the [current native suite](../README.md).

**No complete INSTALL + RESTORE UI case has been verified on this candidate.** The canonical selection joins to 26 BROWSER rows and 11 Android services on each of API 34 and API 36. Manifest declarations, direct executable bits and passing unit tests are not journey results.

## Appliance and Playwright

The Full-6 standalone UEFI QCOW2 is `9c7c9075861debdcd60005bf7a3f3923cc3430b73edd4d1b1f413b7c5f4d978c`. Its runtime change from [Full-5](full-5-witness.md) is `10c0cdf`. The compiled unit directory and release inputs compared byte-for-byte equal; only the Caddy site template changed among the compiled site templates.

In a loopback-only fixture with the actual five-client realm, scoped PostgreSQL, selected Keycloak and Caddy, the stock account-console token exchange returned **403** through the old proxy and **200** with the issuer's fixed upstream HTTP `Host`. Forcing HTTP/1.1 alone on either leg did not fix it. The patch preserves the private upstream address, SNI, CA verification and authorization rules. The comparison stopped at the token response, not at authenticated UserInfo.

On a **new Full-6 site**, external Node Playwright 1.58.2 drove sandboxed Debian Chromium 153 through the private virtio relay to the no-NIC VM. The account console initiated S256, the original disposable owner went through password change and native manual TOTP enrollment, the console redeemed the code (HTTP 200 and bearer), and an empty context reached the login form. The runner then failed at **credentialed and anonymous native readback**. This combined stage does not identify which UserInfo predicate failed. No successful first-use result was written; the intent was not replayed. No browser reboot or restored sign-in ran on that site.

A subsequent **isolated** reproduction used those same compiled templates with the selected Caddy, scoped PostgreSQL and Keycloak 26.8.1 on a new disposable database. Authenticated UserInfo returned **200** with the correct `sub` but no `preferred_username` or `email`; anonymous UserInfo returned **401** without identity disclosure. Importing a realm that declares only its custom `groups` client scope does not synthesize the stock `profile` and `email` scopes. A new import with two UserInfo-only property mappers on the account console passed first-use with all three original identity fields. A native DB comparison showed unchanged client scope attachments, account-role relationships and role scope mappings. No global default scope, application role, verified-email flag or extra token audience was added. This candidate fix and the fixture pass are not a verified Full-7 VM lifecycle.

The optional `--lifecycle --searxng` check runs only after the named Keycloak witness succeeds. It checks the real GROUP entry, original result title/link pairs, denied CSV export and an anonymous context. Its automated positive and negative tests used real sandboxed Chromium against **synthetic HTTPS and search fixtures**, not the Full-6 guest. Its three fixture phase labels are not a boot or disk restore. It does not issue the historical QClient attestation.

## Android

`qualification/scripts/guest-android.sh` ran separate, clean KVM-backed Android emulators outside the appliance, offline, once on API 34 and once on API 36. Per API, all eight pinned APKs matched expected signer, package and installed bytes and were launched. The results below are for service rows, **not independent sessions**. Element X serves four rows.

| Launch observation | API 34 | API 36 |
|---|---:|---:|
| Expected view visible in the foreground (Jellyfin, Seafile, Mastodon, and the four Element X rows) | 7 | 7 |
| Foreground; no matching view verified (Donetick, Home Assistant, ONLYOFFICE) | 3 | 3 |
| Stopped at system permission prompt (ntfy) | 1 | 1 |

A separate fresh-emulator fixture on both APIs tested actual TLS with the released Jellyfin APK. Before enrollment the untrusted CA prevented HTTP. After an ordinary **Settings User CA** enrollment and fingerprint readback, the app sent its public server-info request for the matching hostname, not the wrong hostname. No system/root-store injection or certificate-warning bypass was used. The synthetic server was not accepted as a Jellyfin service. These results prove neither an authenticated appliance session nor original media playback, outsider denial or restored data.

A subsequent **appliance-backed** Android attempt booted a separate blank Full-6 guest, but its transient observer referenced a function-local positional parameter rather than the pinned policy digest. The guest was shut down via ACPI and its disk and intent retained. No public trust handoff was recorded and no Android app contacted that guest. The probe was corrected for a new site; a successful synthetic TLS request must not be counted as an appliance request.

## Native and release status

The earlier Full-5 native lifecycle PASS does not transfer. The first Full-6 native launcher stopped before boot because e2fsprogs was outside its PATH. A new blank site launched with the corrected PATH and refused an unclaimed boot. The strict observer retained only **304 of 305** declared file rows and rejected that phase; it did not proceed to commission, reboot, restore or evaluate Prometheus history. A missing row in the observer is not proof that the corresponding file was absent from the image.

All credentialed tests here use disposable site policy, not operator credentials or an operator MFA device. See [guest journey gaps](guest-journey-gaps.md) for blockers such as missing legitimate second actors, closed native onboarding and required original application data. Disks, enrollment outputs, session material and raw logs are not release artifacts.

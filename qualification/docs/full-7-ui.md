# Full-7 UI qualification — observations

The read-only UEFI QCOW2 SHA-256 is `98ef9e085e16cd7b92759fd1c4b7621c86da01bdbbf471c12c2f65fd11e921ee`. The corrected account-console UserInfo projection is in this build. `image/tests/check-input-bindings.py` verified all **305** compiled bindings (88 release, 134 site-render, 81 site-pki, one fresh-env, one site). This is a bundle check, not a runtime snapshot.

## Appliance Playwright

A new, independent site booted in the no-NIC VM for the external Chromium/Playwright Keycloak lifecycle. The transient observer reported `mount`, `policy` and `issuer` (waiting for verified discovery). These labels do not mean a browser received a credential or authenticated. Only a completed, checked witness with the original subject can establish a phase; an encrypted disk copy alone does not establish restored sign-in. The older [Full-6 run](full-6-ui.md) did not complete first-use.

## Component Playwright: private gateway before SearXNG

Two fresh, isolated trials used the Full-7 compiled policies, real Keycloak, Caddy, oauth2-proxy 7.15.2 and Valkey. They were **not VM boots**. After the stock account-console S256 exchange, UserInfo returned 200 for the original subject and 401 without identity disclosure for an anonymous request. The selected GROUP route initiated the gateway's own S256 flow. Keycloak returned `invalid_scope` to the exact callback (no code); the gateway returned 403 and established no session. The request includes `profile email` but neither scope exists in the imported realm. No authenticated request reached SearXNG.

An isolated, **unapplied** scope-and-claim candidate allowed code redemption but still did not grant access. The selected proxy's deprecated user-ID setting selects its email claim; pointing the email check at genuine email with the original verified flag false correctly denied the callback. Neither this denial nor an authenticated GROUP read under a different policy would prove the selected journey. No user was marked verified, no client grant was added to the product and no operator input is needed.

## Android

There is no Full-7 appliance-backed Android INSTALL or RESTORE result here. See [Full-6](full-6-ui.md) for verified APK launches and the separate Settings/User-CA transport test on API 34 and 36. The corrected Jellyfin observer has an offline regression for policy verification with an argumentless readiness function, plus rejection of changed observer bytes. That is not a successful app connection.

**ntfy component trial, API 34 and 36.** Fresh stock devices ran the signed 1.25.2 app against the actual selected ntfy 2.35.0 binary with the guest’s closed policy and scratch storage. Each trial explicitly denied the optional OS notification permission, enrolled and checked the disposable user CA in Settings, and submitted a purpose-named private topic. The real service returned **403** on the app's anonymous topic-auth request; the app showed **Login required** and the topic-specific prompt. No credentials were supplied. API 36 completed the helper; API 34 initially observed the same denial but the helper failed its final permission flag parser. A separate fresh API 34 run completed with exit 0, including an on-device digest of the installed APK, OS permission readback before and after the lookup, exact-name native 403 and the matching app-owned login barrier. Two intervening API 34 diagnostic attempts stopped before app submission and were not reused. None used guest Caddy or an appliance disk. This is evidence for anonymous denial in the official app, **not** a signed-in grant, retained message or RESTORE.

## Native and suite boundaries

In a separate component trial, two instances of the selected qBittorrent v5.3.0 binary transferred 131,072 synthetic bytes over a private link. The receiver's original info hash, downloaded SHA-256 and added time matched on an independent cold copy after stopping the sole seeder; the copy reported no peers or new transfer. That is not a transfer into P0SITE or a browser predecessor: the guest lacks the admitted disposable seeder/stop fence. No peer was added to the release.

The most recent fully verified native commissioning, reboot and recovery witness is [Full-5](full-5-witness.md), not this build. See the [per-service gaps](guest-journey-gaps.md) for original media, actor and policy dependencies. Executable admission for 26 browser rows and 11 Android service rows per API is distinct from their INSTALL + RESTORE assertions.

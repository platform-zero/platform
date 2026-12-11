# DoneTick: assign and complete a recurring chore

**Browser: passed twice. Android → Web: passed twice with the locally signed 1.2.16 APK. Stock Android: still not qualified.** This is a scoped journey on [`release/p0-qual-donetick.json`](../../../release/p0-qual-donetick.json), not a release or recovery test.

**Domain and certificate cutover:** When DoneTick moves from `*.p0.home.arpa` to a domain we control with a certificate chain trusted by stock Android, replace the locally signed test APK with a verified, publisher-signed DoneTick APK. Keep the WebView’s `https://localhost` CORS allowance; it is independent of TLS. On two fresh sites and clean devices, complete the assigned chore in the stock app without importing the lab CA, then verify the actor and next due date on Web before marking stock Android qualified.

**Generated stacks:** [direct Web, SSO Web and local Android → direct Web](GENERATED-STACKS.md) each passed on two fresh sites. Stock Android remains open. The results below remain pinned to the original gateway-plus-native selection.

## What the browser runs proved

`run.py` boots the read-only guest with a blank `P0SITE`. CHORE1 commissions three independent app accounts in separate circles, with independent issuer and verification-mail credentials. It does not commission a task, invite, shared circle or completion. The serving app keeps public signup disabled.

Through the GROUP-gated `https://donetick.p0.home.arpa`, the owner shared their circle code, `taskdoer` requested membership, and the owner accepted. The owner created a run-unique daily task assigned to `taskdoer`. In another browser context the assignee opened it and selected **Mark as done**. The owner's reloaded detail advanced by exactly one day; the history page displayed `taskdoer` and its own server response had one entry with the assigned user's ID. `taskvisitor` could open their own circle. On the owner's chore detail and edit URLs the application returned 404 for the underlying chore requests. The owner had seen the saved task name in the edit form; the visitor saw **Task not available** and no name field. The owner then reopened the unchanged task. This measures denial through the stock UI, not a forged write request or every DoneTick route.

| Task | VM ready | Next due (UTC) | Visitor detail / edit form |
| --- | ---: | --- | --- |
| Water basil 3c904d6ac3 | 325.1 s | 2026-12-06 12:59:59 | 404 / 404 |
| Water basil f07e04945f | 318.1 s | 2026-12-06 12:59:59 | 404 / 404 |

Both exits were 0 on QCOW2 `c2c604d601ef52b61788aaf7e4e7073c0e1468cbf393a355838f72810ca93a20`. The [local backend derivative](../../../graph/components/donetick/oci/README.md) preserves the stock embedded web UI. The guest routes the app's own JWT to DoneTick only behind the existing browser group/subject check; neither gateway hop receives that JWT. Previously the Circle page returned 200 while its profile, members and circle requests returned 401. A later run reached the owner history but failed the visitor check; it was not counted.

```sh
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/donetick/run.py "$image" "$scratch"
```

## Current candidate: Android → Web handoff

[`paired.py`](paired.py) verifies the exact local APK and the site's TLS/CORS controls. Web sets up the private circle and daily assignment, closes the assignee's browser context, and verifies empty completion history. In a blank API 34 x86_64 AVD the app connects to the private server, signs in as `taskdoer`, finds the unique card showing that assignee, and taps its completion checkmark **once**. Web never performs or retries the completion in this mode. The owner's re-opened detail must show the new due date and the history must display `taskdoer` with exactly one entry matching the assigned user ID. Both visitor checks and the final unchanged owner readback still run.

| Client doing the completion | Unique task | VM ready | Visitor detail / edit |
| --- | --- | ---: | --- |
| Web | Water basil 6d52e0931b | 158.0 s | 404 / 404 |
| Web | Water basil 85f87c8705 | 146.0 s | 404 / 404 |
| Android 1.2.16 **local** | Water basil daf70daaa3 | 152.0 s | 404 / 404 |
| Android 1.2.16 **local** | Water basil 44aa8d0661 | 164.0 s | 404 / 404 |

All four exited 0 on independent fresh CHORE1 sites on QCOW2 `3e1648b14259cee18378c42be09a5a6e5f3d318db94297500cec2323bceddc2c`. Each advanced from `2026-12-06T12:59:59Z` to `2026-12-07T12:59:59Z`. Earlier driver attempts that stopped at the keyboard, detail navigation or an ambiguous checkmark/menu did **not** pass. These are functional results on the candidate, not evidence about the Play build, release approval or recovery.

```sh
# Same SDK and private scratch requirements as the transport diagnostic below.
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/donetick/paired.py "$image" "$scratch" "$local_apk"
```

## What stopped the stock phone

Tested upstream [`v0.1.74/app-release.apk`](https://github.com/donetick/donetick/releases/tag/v0.1.74), `com.donetick.app` **1.2.0 (22)**, targeting API 35, on a blank API 34 Google APIs x86_64 AVD. SHA-256 `05bd4c66650858d3f3bf4d370aaaccd872cfd85b41acaddb3e43d9214db5c920`; signer `ef452740a2d211e427ab9a7ac6e13bcad4de6a0ac3810558d889f1fa4ecb44f3`. The AVD had only private DNS/HTTPS transport and the site's edge CA imported via Android Settings.

A host-side client validated that same CA and hostname and received 200 and the expected self-hosted resource from `https://donetick-native.p0.home.arpa/api/v1/resource`. In the stock app, selecting and saving this private server URL returned to Login. On relaunch, the app process logged `net_error -202` and `Trust anchor for certification path not found`. No account was submitted, so this is a transport finding, **not** an authentication failure or a phone result. The credential-free diagnostic repeated the trust failure on another fresh VM (ready in 343.1 s) and blank AVD, and returned exit 1. Earlier runs that timed out getting to Server URL are inconclusive, not additional TLS observations.

`inspect_transport.py IMAGE SCRATCH APK` defaults to the publisher-signed 1.2.0 build. The diagnostic verifies the APK digest and signer before boot, verifies the server hostname using the site CA, and selects the server through the real app UI. Neither mode enters account credentials, modifies the APK or system trust store, or disables certificate validation.

[Upstream added user-installed CA trust](https://github.com/donetick/frontend/commit/2e5f0a372537aa10778c46044e8784723823e8f8) after that APK was published. Also checked the publisher's `v0.1.76-beta.9` APK, version **1.2.2 (24)**, SHA-256 `2be60f9442a2bab686ba342f2b5f08d520ef7f59670e9abfef147aa25030cbd1`: same verified signer, published before the fix, no `networkSecurityConfig` declaration. It was inspected, not run. Source code and store listings are not a verified newer binary. While using the lab CA, a publisher-distributed build must also trust that user-installed CA; after the domain and certificate cutover, that workaround should no longer be necessary. Verify its identity, complete the assigned task in that app, and read the resulting actor and next date on Web on two fresh sites. Do not reuse the browser's completion as the phone's result.

The [upstream distribution discussion](https://github.com/donetick/donetick/issues/468) points to [Google Play](https://play.google.com/store/apps/details?id=com.donetick.app). The latest APK asset found in the upstream release lists in this check was still 1.2.2. To supply a newer Play artifact from an authorized device, `adb shell pm path com.donetick.app` lists the installed base and splits. Export **only** those APK files, with the Play version and device ABI; do not export app data, accounts, keys or tokens. A bundle for a different ABI may not run on the x86_64 AVD. Verify each split's package/version, APK signature, publisher identity and digest before pinning it; the local signer is not a substitute.

### Local build: credential-free transport diagnostic

The separate `--client local` mode pins `com.donetick.app` **1.2.16 (37)**, built from upstream frontend commit `2e5f0a372537aa10778c46044e8784723823e8f8`. APK SHA-256: `86c7ff64607d4309fc50a52af020b5d2822aeba32104b7a54f44d935612a9a88`; **local**, not publisher, signer SHA-256: `ae98135ca352fc54d98c49bb12a0e080063874bfd7a22efa2ebcdfebc26b5b6e`. It cannot satisfy the stock pin.

The WebView serves its bundled UI from `https://localhost`; its destination is still `https://donetick-native.p0.home.arpa`. On the original CHORE1 image, the verified resource returned 200 without `Origin` and 403 with the WebView origin. The local app itself reported **blocked the request (CORS)** at Save & Connect on that image; this was after reaching the HTTPS endpoint, not a second stock certificate error. The replacement CHORE1 serving config adds this exact HTTPS origin to DoneTick’s CORS allowlist. Ordinary guests, the isolated signup initializer, realtime policy and gateway rules are unchanged. The origin is not an account or a permission to complete a chore.

```sh
# ANDROID_HOME must point to the SDK described in ../seafile/ANDROID.md.
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/donetick/inspect_transport.py \
  --client local "$image" "$scratch" "$local_apk"
```

In this pinned build **Save & Connect** fetches `/api/v1/resource` and saves the URL only for a resolved response below 500. The diagnostic requires return to Login and reads back the saved URL in Settings after a process restart. A verified host-side control independently requires 200 with signup disabled and the exact allowed origin; an unlisted origin must receive 403 with no CORS grant. Silence in logcat, a host-only success or navigation alone is not a positive result.

**Result:** exit 0 unattended on replacement QCOW2 `3e1648b14259cee18378c42be09a5a6e5f3d318db94297500cec2323bceddc2c`, fresh CHORE1 site (ready in 160.0 s), blank API 34 Google APIs x86_64 AVD. From the offline task screen the driver opened the drawer, returned to Login, saved the native HTTPS URL and verified it after relaunch. The origin controls returned 200 / 403 as expected. An earlier run required help navigating the offline screen; an AVD boot timeout and a VM that failed to commission are not phone results. This verifies transport for the local APK only. This diagnostic entered no credentials and completed no chore; the separate paired runs above exercised those steps. Neither qualifies the stock client or approves a release.

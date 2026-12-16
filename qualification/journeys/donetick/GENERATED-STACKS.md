# DoneTick: generated authentication stacks

This is the recurring chore journey, not a Debian release or deployment approval. The [original CHORE1 results](README.md) used a different stack. The two generated selections never enable each other's entrance.

## Fresh PostgreSQL builds

For a new Debian installation the [direct selection](stack-direct.json) has two application roots. The compiler adds PostgreSQL, its initializer and a dedicated `donetick-db-init` job. Only the three native accounts are enrolled. The SSO variant uses the same storage policy with a different application binary and a separate issuer path. See [database bindings](../../../image/databases.md). The receipts below predate PostgreSQL and are not acceptance for a new build.

## Direct browser receipts

[Direct selection](stack-direct.json): DoneTick r3 and Caddy r3 only. The auth plan grants `donetick-native` and no other route. `CHORENATIVE1` enrolls three independent native accounts in separate circles, without issuer users or mailboxes. The clean browser can resolve only `donetick-native.p0.home.arpa` and verifies that fresh site's edge CA. The API enables neither public signup nor circle membership by default.

QCOW2 SHA-256 `3edd9b04d43802df0026159a547937e89c083373ff734b3761fef6ac1f968039`. On each fresh Debian site the owner invited `taskdoer`, approved membership, and assigned a daily chore. `taskdoer` completed it; the owner saw exactly one matching actor ID and the next due date advanced from December 6 to December 7 at 12:59:59 UTC. `taskvisitor` could open their own circle but could neither view the task nor load its edit form. The owner reopened the unchanged object after both refusals.

| Site | Task | VM ready | Visitor detail / edit | Exit |
|---|---|---:|---|---:|
| <a id="d1"></a>D1 | Water basil b45163f257 | 106.0 s | 404 / 404 | 0 |
| <a id="d2"></a>D2 | Water basil c8a51de6b9 | 100.0 s | 404 / 404 | 0 |

## Android direct

Same direct QCOW2, new site and blank emulator per invocation. The locally signed 1.2.16 (37) APK uses its own native login. Only Android taps completion; the owner's browser checks the attributed history and due date. A1 did not boot its emulator and is not evidence. The next two independent runs passed:

| Site | Task completed by local APK | VM ready | Owner readback | Visitor detail / edit | Exit |
|---|---|---:|---|---|---:|
| A2 | Water basil c9f19d9e5d | 146.0 s | taskdoer once; +1 day | 404 / 404 | 0 |
| A3 | Water basil d03b818660 | 204.1 s | taskdoer once; +1 day | 404 / 404 | 0 |

The [publisher-signed app](README.md#what-stopped-the-stock-phone) is a different client: stock 1.2.0 originally stopped at lab TLS before login. Neither the generated Web runs nor the local mobile runs count towards the stock direct gate. The current Play build is untested.

### Run the stock gate after certificate cutover

`paired.py --stock` pins the upstream **1.2.0 (22)** APK digest and publisher signer before booting. Supply a generated direct image commissioned for a dedicated `donetick-native.<real-domain>` origin, serving its Android-trusted certificate chain through the guest's own Caddy. The driver reads `public_host` from the serving config; there is no URL override, host TLS terminator, public connection or imported lab CA. The host checks the real certificate chain on the forwarded guest port and the Android WebView CORS policy before opening a phone. Both a blank Android device and Chromium connect only to that guest. Do not give the test a production site or its private key.

```sh
PATH="/usr/sbin:$PATH" ANDROID_HOME="$sdk" python3 -B qualification/journeys/donetick/paired.py \
  --stock --sha256 "$direct_pin" "$cutover_direct_image" "$private_scratch" "$publisher_1_2_0_apk"
```

For the [Datamancy direct image](../../../image/domain/README.md#separate-donetick-direct-image),
add `--datamancy-direct --direct-crl "$direct_der_crl"`. This requires an independently reviewed, allowlisted,
read-only image and the current signed CRL for the **direct** certificate, not the SSO certificate.
The fixture checks the application database before handoff, supplies the installed one-name leaf through
the guest's restricted runtime channel, and checks the clean stopped filesystem for SQLite signatures.
It does not publish that fixture or use public DNS; the receipt is `private-forward-stock-direct`, not Internet ingress evidence.

One invocation provisions two independent sites with distinct guest-issued UUIDs and two clean devices. Each stock phone must save and reopen the intended server, sign in as `taskdoer`, open the unique assignment and select **Mark as done** once. Web must confirm exactly one attributed completion, a one-day advance, and both visitor denials. Only after the second clean exit does the driver emit `stockSites` with both receipts. An offline driver test or a pre-cutover refusal is not a stock pass. The earlier `.home.arpa` run refused before launching either client and has no scored stock action.

### Datamancy native direct pair — PostgreSQL

On 15 December 2026 the publisher-signed 1.2.0 (22) app passed on two fresh sites in one invocation, image `46335f33b56b892e004ec88fadca7b39724d2d3d14d6dff704cc6875cadf185b`. The guest served `donetick-native.datamancy.net` on the private forward with the managed one-name leaf and a checked direct CRL. The PostgreSQL role, table and TLS checks preceded each handoff. The independent browser saw exactly one completion by `taskdoer` and the due date advance from 15 to 16 December at 12:59:59 UTC. Both visitor checks returned 404 on both sites.

| Fresh site UUID | Phone action | Stopped site |
|---|---|---|
| `d93ce320-fb6a-4084-8a5c-f63f721f2eaa` | Water basil `f7ee4a0edf` | Clean ext4, 0 SQLite signatures in 1,248 application-volume files ≥100 bytes |
| `3f016e2f-5e8b-423e-8cda-f5f3114ea030` | Water basil `4245d41436` | Clean ext4, 0 SQLite signatures in 1,248 application-volume files ≥100 bytes |

Both guests stopped cleanly with no recorded swap or OOM kill. This is `private-forward-stock-direct` evidence only. It does not qualify DoneTick SSO, Internet access or an existing installation.

### Historical direct pair before PostgreSQL

Stock publisher APK 1.2.0 (22) passed on two fresh sites, serially, from `2dc321e0467fbe0848f095a9ac2a541053b5af7bf1e8b220cef1acc7445213e1`. Both used `https://donetick-native.datamancy.net` with its managed production-trusted leaf, without installing a test CA. The phone saved and reopened the site setting, signed in as the native assignee, and completed its unique task. A separate owner browser observed one attributed completion and the due date change from 2026-12-13 12:59:59 UTC to 2026-12-14 12:59:59 UTC. Both visitor checks returned 404 on each site.

| Fresh site UUID | Phone action | Exit |
|---|---|---|
| `18c0a8c3-2063-4608-b37a-e979842dc5b8` | Water basil `7bdc3ebfad` | Clean |
| `a97505d0-0264-44f7-af1c-bb1a660e933d` | Water basil `f170fddfe6` | Clean |

This is `private-forward-stock-direct` evidence, not a Keycloak row, production DNS change, or off-LAN verification. The Android driver handles the stock settings keyboard and bottom notifications Snackbar without modifying the APK or repeating the task completion.

## SSO binding

The pinned v0.1.85 UI implements authorization code flow with state and S256 PKCE, but the upstream generic OAuth2 handler in `internal/user/handler.go` looks up the account with `FindByEmail`. That is not a stable issuer/subject binding. The [SSO selection](stack-sso.json) keeps the gateway group check, registers a distinct `donetick` client with the single browser callback `/auth/oauth2`, and installs the [SSO-only derivative](../../../graph/components/donetick/oci/sso/subject.go). It does not enable `donetick-native` or register an untested Android deep link.

The isolated signup initializer writes a unique, create-only `(issuer, sub)` key on the native account. The serving daemon has neither the signup inputs nor permission to offer password login. Its callback uses `golang.org/x/oauth2` to exchange the code and `go-oidc` v3.17.0 to validate the ID token against the pinned issuer, audience and keys over verified TLS. An unbound subject is not an invitation to create an account. DoneTick issues its own session for the bound user and enforces circle membership. Display name, username and email are not lookup keys. Issuer MFA is mandatory; the callback refuses rather than bypasses a separately configured native second factor.

## SSO browser receipts

QCOW2 SHA-256 `40f705679f77b07488759b16f5e48f58eb7d45da17e930db721783b5cb061d63`. On both fresh sites the owner started at DoneTick and signed in through the group gate and the application client. In a new browser context, the owner signed in to the issuer's account console, then opened a cold DoneTick with that warm issuer. The driver observed the gateway callback, the **separate** DoneTick S256 authorization request, browser return, successful app code exchange and the same native user ID. It received no DoneTick passwords. The native login endpoint returned 403. The assignee and visitor each obtained their own native profiles through SSO. The owner verified exactly one attributed completion and a one-day due-date advance. The admitted visitor could use their own circle but received 404 opening the exact chore and edit form. After native app logout, issuer logout and gateway sign-out, opening DoneTick prompted for issuer credentials again.

| Site | VM ready | Issuer subject / native owner ID | Task completed by assignee | Visitor detail / edit | Exit |
|---|---:|---|---|---|---:|
| S1 | 503.1 s | `ee5ac753-9c0e-44c1-acc0-1fb6fb6dd7c9` / 1 | Water basil 970fcd7938 | 404 / 404 | 0 |
| S2 | 272.1 s | `5989abd2-2108-45ab-bb9e-f231ce54223e` / 1 | Water basil 55c33a21c5 | 404 / 404 | 0 |

The native ID is local to each independent site. Input bindings passed on both bundles; a separate SSO build with the direct archive was rejected. A clean derivation from the pinned Go SDK, upstream archive, modules and shipped frontend produced a byte-identical SSO OCI archive. These checks do not qualify an Android SSO return, stock direct login or recovery.

## Reproduce

Build each selection against its matching pinned DoneTick OCI with `image/build-profile.sh image`. Use the [browser prerequisites](../seafile/README.md) and for the local-only phone, the [Android SDK prerequisites](../seafile/ANDROID.md). Each invocation allocates a new site; no credentials, browser state or writable disks are reused.

```sh
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/donetick/run.py --direct "$direct_image" "$scratch"
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/donetick/paired.py --direct "$direct_image" "$scratch" "$local_apk"
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/donetick/run.py --sso "$sso_image" "$scratch"
```

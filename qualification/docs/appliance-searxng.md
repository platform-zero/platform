# SearXNG appliance browser case

**Not qualified.** The scoped case is `searxng--workflow--web--browser`. Select it with the [appliance command](appliance-playwright.md#non-effectful-admission) and a **new** case directory. `search.datamancy.net` identifies the historical manifest row; the only application destination is `https://websearch.p0.home.arpa/`. Neither a direct upstream request nor the similarly named OpenSearch host tests this route.

## What happened on the appliance

On a new no-NIC full-selection site, the `88e72e7` executor ran against the read-only `f8f113a` release image (`98cc5f1bf1a9d2321de5681f3cd50280ce44a27ed22798fafadeb32ec1954de5`). The original owner's strict Keycloak first-use result matched its intent. The search runner journaled its own intent bound to that owner, validated the issuer, gateway and application using the handed-off CA/leaf pins, and used its **own** fresh Chromium context. It followed the real GROUP redirect and the edge's `openid profile email groups` / S256 authorization. After password and TOTP submission, the original state-bound, code-bearing gateway callback returned **HTTP 500** (`edge-callback-http-500`). The driver did not read or publish the error body, consume the code a second time, or reach the search page.

This is appliance evidence for the **callback status**, not for a particular proxy error message, token endpoint status, or successful search. There was no search result or original-content oracle. Denying an unverified owner does not establish the required denial of CSV export by an authenticated search user. The scoped runner exited 1. The original `case/stopped.json` (`/mnt/media/p0-search-edge.W2X1neMW/`, SHA-256 `91d3947abe171b27002760a0325e9980fa4ff5b297995200dc2eac3ce57f655d`) matched the invocation and `first-use` stage. No INSTALL, reboot intent or RESTORE was published. This stop is not a filesystem or initializer success receipt. The VM is stopped and the site is not a retry target.

## Why the gateway configuration changed

Previously, the actual gateway requested `profile` and `email` scopes which the imported realm did not define for `p0v3-edge`. Separate fresh native component trials observed `invalid_scope` and no code. The fresh-site renderer now defines exactly those two optional scopes for the edge client. They project only the username, email and **stored verification boolean**, only into the ID token; there is no new default scope, account role, group membership or synthetic claim. The guest uses the pinned proxy's native email selector. Its session user is still the original `sub`.

A fresh component trial with those settings saw one successful code redemption, `email_verified=false`, callback 500, unauthenticated session status 401, and no forward to the protected upstream. The appliance callback is consistent with that result. The VM witness does not inspect gateway tokens or logs to infer that cause. Relative to the image on which Keycloak qualified, the only changed non-archive bundle files were `site-templates/identity-realm.json` and `site-templates/auth-gateway.env`; all unit definitions, initializer identities and the image inventory matched.

## Original prerequisite and pass criteria

On the stopped `f8f113a` release the commissioned `labowner` is deliberately **email-unverified**. The compiled realm has no SMTP configuration. The selected native Stalwart mail initializer requires an empty account directory: healthy SMTP/IMAP listeners are not proof that this owner has a mailbox. No existing site may be re-imported, and neither an administrator setting a flag nor accepting an unchecked email claim constitutes ownership verification.

The fresh-site integration is authorized. The scoped SearXNG case now requests [private owner delivery](../../image/commissioning.md); the standalone Keycloak case does not. No operator password, public mail, administrative verification flag or profile-edit grant is involved.

### Native mail component (not a browser phase)

A fresh Stalwart component using both selected OCI images rejected creation of `p0.invalid` as a native domain (`x:Domain/set`, `name`). The revised recipe keeps the commissioned `labowner@p0.invalid` and uses one exact, sender-specific local SMTP envelope mapping into the original owner's new read-only mailbox at `labowner@p0.home.arpa`. It does not change the `To` header, create a catch-all or enable relaying.

On a different fresh component the native initializer exited 0. A send-only SMTP identity submitted a unique fixture message over SMTPS to the commissioned address; the mailbox reader authenticated over IMAPS, opened INBOX read-only, and fetched the marker. Sender credentials that worked for SMTP got EOF on IMAP login, accompanied by native `security.unauthorized` / `imapAuthenticate` (EOF alone was not accepted). The reader could not submit to its own valid mailbox, a foreign SMTP recipient was refused before DATA, and the mail daemon stopped normally. Bounded component record: `/mnt/media/p0-search-post.uQae2xJg/native.RryBYAGg/events`, exit 0. There was **no Keycloak message or verification** in this component.

A subsequent **separate native component** (`/mnt/stack/p0-owner-msg.f94KGGQW/events`, exit 0) combined the compiled opted-in realm, Keycloak, PostgreSQL, Caddy, Stalwart and the strict account browser. The original subject was imported unverified. The browser retrieved Keycloak's genuine message over authenticated IMAPS, consumed its action in the original account flow and passed the strict profile/anonymous checks. A bounded SQL predicate for that same subject and address changed from false to true. The component used a loopback-only namespace and moved the untested Stalwart HTTP port to avoid a collision; it did **not** test the search UI, a VM reboot or a restore.

### Search serving port

Inspection of the queued mail-capable image found a second issue before spending first use: the r10 search route selected `searxng-web:8080`, but that Nginx listener serves `/healthz` and explicitly returns 404 for everything else. That dispatch was cancelled **before admission or creation of a site** (`/mnt/media/p0-search-owner.cwcEHQtz/pre-effect-stop.txt`), not counted as an appliance result.

The guest now uses `searxng-web:8443` on the same `search-web` network. Caddy verifies the upstream TLS name `search` with the selected service's exported **public CA only**, and sets HTTP Host to `websearch.p0.home.arpa`. Readiness stays on port 8080. Replacing just that final proxy node in the new compiled Caddy JSON with the old node reproduced the entire old JSON tree: authorization, denial branches, public names, certificates and every other route were unchanged.

### Same-browser account readback

A loopback-only component using the actual gateway, Caddy route, web wrapper, SearXNG and native corpus initializer confirmed the health listener returned 404 for `/`, while the verified TLS listener returned 200. After authenticated search, the old host-side browser guard blocked Keycloak's own **query-mode** account-console return. A separate bounded observation identified a main-frame account document carrying a code; no URL, state, code or credentials were logged. The guard now admits only the account console's own issuer, path, state and single code, and only its matching one-time S256 exchange. It does not use the gateway code or admit arbitrary issuer redirects.

On another new component (`/mnt/stack/p0-search-sso.38V8Gqg9/events`, exit 0), the unmodified strict runner passed genuine owner verification, a separate stock search login, both exact results, both authenticated CSV denials, original-owner UserInfo and fresh anonymous denial. **This is component evidence only**: no appliance boot, settlement, shutdown or restore happened in that namespace.

The appliance first-use witness must start with an empty authenticated INBOX. In the original browser flow it must see Keycloak's verification notice, receive exactly one native message for the commissioned address, validate the issuer/subject/address and action URL, and open it **once** in that context. Only Keycloak validates the signed action. The helper does not persist the message or URL; a timeout never authorizes resend. The retained receipt is linked to the original strict account UI and separate search results. Use a fresh case directory, never the stopped site.

### Appliance INSTALL, stopped on reboot (not a qualification)

The `5c09d4e` invocation on immutable `1087e05` QCOW2 `31e682f52cace80d50769a67d609882d6509b7c68ec372e01efe5a187fd8ad55` **published INSTALL** at `/mnt/media/p0-search-serving.gQG02uSy/case/` (`install-result.json` SHA-256 `1e14e907bdcfabc7c7e63c7e67987370d9c6f3486a18d9f008757503028671ea`). Independent first-use-only review verified the original private delivery, strict owner UI and search result with both exact native title/link pairs, authenticated GET/POST CSV denial, fresh anonymous denial, initializer settlement, clean shutdown and offline fsck. The no-policy reboot was attempted. The second search browser stopped at `edge-callback` (`stopped.json` SHA-256 `b079bf657752be3aa020f2accfd10d6b2c887f356c0bd0f0134de70d3d101025`); **no reboot check or restore**. That stage does not establish a callback status, an OTP rejection or a failed upstream.

First use waited for the native search front and gateway, but the old reboot/restore handoff only waited for the issuer. The observer now waits for the gateway, search daemon and search wrapper's existing `ExecStartPost` readiness on **every** search phase. Mail readiness and credential handoff remain first-use only. The runner distinguishes a nonredirecting OTP response, an original state-bound callback refusal and a forbidden/unavailable home response from that callback, without reissuing the request. This addresses an observed readiness gap; it does not retroactively diagnose the stopped site.

Qualification still requires all of the following **in one invocation**:

- The stock search page returns exactly the original `Otter astronomy` and `Otter habitat` title–link pairs from the native private corpus. Authenticated CSV export is denied and an untouched anonymous context cannot read the results.
- The original search oracle and owner UI records are linked to INSTALL. The no-policy reboot and independent encrypted RESTORE read the **same** oracle and subject. A Keycloak-only result cannot certify SearXNG.
- Native initializer settlement (including the original corpus initializer), clean unmount/power-off, offline fsck and the original-source fence must all pass under the same lifecycle rules as the Keycloak case.

The isolated Chromium controls exercise these success and failure predicates with synthetic data; they are not appliance phase results. This dispatch does not claim historical QClient/C1 execution or qualify the full release.

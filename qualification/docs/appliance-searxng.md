# SearXNG appliance browser case

**Not qualified.** The scoped case is `searxng--workflow--web--browser`. Select it with the [appliance command](appliance-playwright.md#non-effectful-admission) and a **new** case directory. `search.datamancy.net` identifies the historical manifest row; the only application destination is `https://websearch.p0.home.arpa/`. Neither a direct upstream request nor the similarly named OpenSearch host tests this route.

## What happened on the appliance

On a new no-NIC full-selection site, the `88e72e7` executor ran against the read-only `f8f113a` release image (`98cc5f1bf1a9d2321de5681f3cd50280ce44a27ed22798fafadeb32ec1954de5`). The original owner's strict Keycloak first-use result matched its intent. The search runner journaled its own intent bound to that owner, validated the issuer, gateway and application using the handed-off CA/leaf pins, and used its **own** fresh Chromium context. It followed the real GROUP redirect and the edge's `openid profile email groups` / S256 authorization. After password and TOTP submission, the original state-bound, code-bearing gateway callback returned **HTTP 500** (`edge-callback-http-500`). The driver did not read or publish the error body, consume the code a second time, or reach the search page.

This is appliance evidence for the **callback status**, not for a particular proxy error message, token endpoint status, or successful search. There was no search result or original-content oracle. Denying an unverified owner does not establish the required denial of CSV export by an authenticated search user. The scoped runner exited 1. The original `case/stopped.json` (`/mnt/media/p0-search-edge.W2X1neMW/`, SHA-256 `91d3947abe171b27002760a0325e9980fa4ff5b297995200dc2eac3ce57f655d`) matched the invocation and `first-use` stage. No INSTALL, reboot intent or RESTORE was published. This stop is not a filesystem or initializer success receipt. The VM is stopped and the site is not a retry target.

## Why the gateway configuration changed

Previously, the actual gateway requested `profile` and `email` scopes which the imported realm did not define for `p0v3-edge`. Separate fresh native component trials observed `invalid_scope` and no code. The fresh-site renderer now defines exactly those two optional scopes for the edge client. They project only the username, email and **stored verification boolean**, only into the ID token; there is no new default scope, account role, group membership or synthetic claim. The guest uses the pinned proxy's native email selector. Its session user is still the original `sub`.

A fresh component trial with those settings saw one successful code redemption, `email_verified=false`, callback 500, unauthenticated session status 401, and no forward to the protected upstream. The appliance callback is consistent with that result. The VM witness does not inspect gateway tokens or logs to infer that cause. Relative to the image on which Keycloak qualified, the only changed non-archive bundle files were `site-templates/identity-realm.json` and `site-templates/auth-gateway.env`; all unit definitions, initializer identities and the image inventory matched.

## Missing prerequisite and pass criteria

The commissioned `labowner` is deliberately **email-unverified**. The compiled realm has no SMTP configuration. The selected native Stalwart mail initializer requires an empty account directory: healthy SMTP/IMAP listeners are not proof that this owner has a mailbox. No existing site may be re-imported, and neither an administrator setting a flag nor accepting an unchecked email claim constitutes ownership verification.

A positive run needs an approved **fresh-site** way for this same owner to receive and redeem Keycloak's genuine verification message through their own authenticated private mailbox. This requires an explicit commissioning decision about the mailbox and scoped sending identity; it does not require an operator password, public mail, or granting the owner permission to edit profiles. The current path provisions neither the mailbox nor a mail-sending credential for Keycloak. Once the prerequisite exists, use another fresh invocation, not this stopped site.

Qualification still requires all of the following on the appliance:

- The stock search page returns exactly the original `Otter astronomy` and `Otter habitat` title–link pairs from the native private corpus. Authenticated CSV export is denied and an untouched anonymous context cannot read the results.
- The original search oracle and owner UI records are linked to INSTALL. The no-policy reboot and independent encrypted RESTORE read the **same** oracle and subject. A Keycloak-only result cannot certify SearXNG.
- Native initializer settlement (including the original corpus initializer), clean unmount/power-off, offline fsck and the original-source fence must all pass under the same lifecycle rules as the Keycloak case.

The isolated Chromium controls exercise these success and failure predicates with synthetic data; they are not appliance phase results. This dispatch does not claim historical QClient/C1 execution or qualify the full release.

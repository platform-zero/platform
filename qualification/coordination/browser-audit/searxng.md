# SearXNG — source-only browser audit (`f1deca3` baseline)

**Verdict:** historical three-phase appliance pass; current release unverified. The appliance runner already exercises the stock search UI. Its CSV check can, however, mistake result bytes in an error response for a refusal. This is a harness finding, not an observed product disclosure.

**Selection and delta.** `release/p0-canonical-full.json` selects `v3/searxng/r1`; `release/downloaded-candidate-inventory.json` pins `2026.10.30-ffa88e3ba`, linux/amd64 manifest `sha256:e2ee9d55b73ce5b531b3d7b9aca3578c7517b3762a2a6153bee28b2645dda51e`. [Historical pass](../../docs/appliance-searxng.md): executor `61cdfec`, image `1087e05` (`31e682f52cace80d50769a67d609882d6509b7c68ec372e01efe5a187fd8ad55`), both CSV methods returned 403 on every boot. The search fragment, runtime and image pin are unchanged, not the release: 42 → 40 entries, BookStack/Huly/Portal removed, Wiki.js added, MariaDB r2 → r3; 52 initializers now rather than 56 (`image/README.md`). Only the committed report was inspected, not its site.

**Entrypoint.** `qualification/cases/manifest.json` (`cases` + `applianceCases`) has one `searxng--workflow--web--browser` match. `search.datamancy.net` is its historical selector. Appliance path: `qualified-runner.py:appliance_browser` → `searxng-browser.py:execute_appliance_browser` → `appliance_keycloak_case.py` → pinned transport and `guest_searxng.{py,cjs}`, **not** Python's single-origin `execute`. `GuestCoreSiteInputs` / `SearxngRuntime.guestConfigurationInputs` select a POST form, HTML/JSON only, no public engines, SQLite FTS5 on `/corpus/documents.db`. `GuestIngressWiring` / `GuestIngressInputs.searchServingRoute` retain r10 GROUP `admins|operators|agents` at `https://websearch.p0.home.arpa/`, verified upstream TLS `searxng-web:8443`, SNI `search`. Wrapper port 8080 is readiness only; the appliance `search` host is OpenSearch.

**Lifecycle witness — retain, don't duplicate:**

- **INSTALL:** V2 private owner delivery, original `labowner` (`operators,users`, `IdentityRuntime.guestInputs`), password change, TOTP enrollment, genuine mailbox verification, strict Keycloak UI. Separate Chromium context, pinned app/edge/issuer, owner signs in through GROUP and submits `otter`. Exactly `Otter astronomy` → `https://example.invalid/fixture/stars` and `Otter habitat` → `https://example.invalid/fixture/otter`; neither link followed. Signed-in CSV GET navigation and POST fetch (not a second UI gesture) denied. Independent account-console S256 exchange / original-subject UserInfo; untouched anonymous search redirects to empty issuer login, no results.
- **No-policy reboot:** new context, original subject, saved password/TOTP, same TLS pins, UI/denials and INSTALL pair digest. No new mail redemption or enrollment. `private-browser-transport.sh` already checks gateway/search/wrapper readiness every phase and initializer stamps/skip states against the release plan.
- **Independent RESTORE:** authenticated age recovery to a separate byte-exact site, stopped original exclusively leased. No policy or corpus reseed. Re-read the original owner and search oracle, repeat UI/denials, require settlement, clean shutdown/fsck and unchanged source/release. The deterministic result pair alone cannot distinguish recovery from reseeding.

**Fixed — `suite defect` (single-origin adapter only).** `searxng-browser.py:execute` filtered titles and searched arbitrary markup for URL substrings; swapped links or extra results could pass. Require the real main-frame POST/200 and exactly two visible linked titles with their observed destinations. Compare paired oracle on RESTORE; do not migrate unpaired evidence. CSV GET now requires direct 403 without download headers or original result markers.

**Outstanding:**

- `shared harness` — `guest_searxng.cjs:run` checks GET status/headers/no `article h3`; POST only status/headers. Both accept plain-text result bytes and `DENIED` includes 404. See the tested proposal below; the committed helpers and release wiring are unchanged.
- `missing fixture/identity` — no original signed-in non-group actor in the owner-mail policy. Anonymous redirect and owner format denial do not prove a nonmember gets Caddy's 403. The release owner approved a fresh, search-only unentitled person at `684dc8c`; the implementation and remaining integration gate are below. This does not retrofit V2 sites.
- `needs live evidence` — only an independently authorized fresh lifecycle on the exact current image and reviewed closure could qualify it. Native/API and historical QClient remain separate claims.

**Offline controls** (checkout root; no browser launch, product access or phase artifacts):

```
python3 -B qualification/runners/test_searxng_browser_oracle.py -v
# 4 passed: exact pairs; swapped/extra/hidden rows; unpaired RESTORE rejected; clean refusal vs data/status/header/redirect faults.
node image/tests/private-browser-searxng/test-account-sso.cjs
# exit 0, existing synthetic state/PKCE controls.
python3 -B image/tests/private-browser-searxng/test-integration.py Integration.test_every_first_party_executable_is_pinned Integration.test_search_wait_observes_serving_jobs_on_every_handoff_mail_only_on_first_use Integration.test_actual_compiler_adapter_authorities_and_group -v
# 3 passed: closure, handoff readiness, r10 route contract.
node --test image/tests/private-browser-searxng/audit-csv-refusal.cjs
# Current unpatched baseline, expanded controls: exit 1 (11 passed / 32 failed, including GET/POST result disclosure and missing endpoints).
bash image/tests/private-browser-searxng/check-csv-proposal.sh
# Fresh temporary copies, zero-fuzz patch dry-run/apply: exit 0. Same JS controls 43/43; existing SSO control exit 0; Python status checks 1 positive + 12 negatives OK.
```

**Coordinator review — [CSV proposal](proposals/searxng-csv-refusal.patch), not integrated.** Stock HTML search and the result oracle are untouched. Check the GET navigation and same-origin, redirect-error POST against direct main-frame responses at their exact URLs. Both require 403, text MIME, no disposition/encoding/ambiguous framing, an explicit 1–4096 byte length, completed transfer size matching that length *before* `body()`, and matching bytes. Admit only unambiguous corpus-free refusal text (`Forbidden` or `<p>CSV refused</p>`, optional line ending); no body leaves the check. The current product's actual body/framing and Chromium size reporting were **not observed**. A different representation must stop for review, not be accepted on status alone.

**CSV-only pin impact (superseded if combining the nonmember patches below):** `image/test-private-browser-transport.py:SEARCH_CODE` would need `guest_searxng.cjs` → `5151f7abdf40b5537162bcb17ac7c9d07bcd7cab58b8b33a9450686bbb01bb0a`, `guest_searxng.py` → `f07e79217e6301284876d694840831c95a0520dd79197820a3038807c44228db`. Then recompute the transport entry in `appliance_keycloak_case.py:HOST_CODE` and affected `sourceClosureSha256` values (Keycloak/search/Wiki share that executor). Seafile consumers of the unchanged JS exports must review any dependent closure pin too. No manifest, image or Chromium repin proposed here.

### Approved nonmember — implemented source, proposed integration

`qualification/runners/guest_searxng_nonmember.{py,cjs}` runs **after** the checked original owner, paired result oracle and CSV refusals. `searchvisitor` is an independent original UUID, initially unverified, with no groups or application roles. On INSTALL the broker journals before each release: temporary password, replacement, TOTP enrollment and one issuer/subject/recipient-bound message from the visitor's initially empty read-only mailbox. Only Keycloak consumes the verification link. The browser must reach **gateway `/oauth2/auth` 202 first**, via its state-bound callback, with singleton original subject/login/email and no groups. Only then can that context visit the exact `websearch` `/search?q=otter`: direct 403, empty response bytes and no rendered original titles or links. A separate empty context at the same URL must reach the issuer login, not the signed-in refusal. Reboot and RESTORE accept only original enrolled custody, INSTALL-linked search oracle and prior witness pins; no new password change, seed or mail. An uncertain first use cannot be replayed.

**For coordinator review only:** stack the CSV patch with the [commissioning](proposals/searxng-nonmember-commission.patch), [v2 case/receipt](proposals/searxng-nonmember-case.patch) and [relay](proposals/searxng-nonmember-relay.patch) proposals. Explicit case opt-in and versioned `P0-COMMISSION-SEARXNG-V1` select `guestRosterTemplates` with a null group; no Caddy route/matcher changes. The `N/0` prelude carries initial slots only on first use; the second private IMAP connection is INSTALL-only. The combined proposed `SEARCH_CODE`/`HOST_CODE` pins are in those diffs; recompute case closures at integration. The roster-image pin is intentionally **unset**. No release, manifest, shared helper, grant or product was changed in the worktree.

**Offline result:** `image/tests/private-browser-searxng/check-nonmember-proposals.sh` applied all four proposals to temporary public copies: **53 Node controls passed; 8 custody, 3 opt-in/frame/pin and 3 existing integration controls passed**. Controls include synthetic install/recovery document transitions, wrong gateway subject before any resource read, denial with original data, mixed/default policy refusal and lost acknowledgement. No Kotlin bundle or image build. Real gateway return headers, native verification, Chromium's empty-403 rendering and the three-phase lifecycle on a capable release remain `needs live evidence`, not new actor-policy decisions.

**Grade:** historical appliance evidence on the older image; source trace and isolated predicate controls on this branch. No current-release HTTP behavior, actor or disk recovery observed.

# SearXNG: private corpus search

For **real upstream search**, use the separate [opt-in scoped journey](REAL-SEARCH.md). The default runner, generated SSO selection, and scored case below remain offline.

Two independent Chromium contexts use the shipped `websearch.p0.home.arpa` route. `search.p0.home.arpa` is the OpenSearch API, **not** the browser entry point. The opt-in `SEARCH1` roster on [this selection](../../../release/p0-qual-searxng.json) adds an ordinary `/agents` reader and an ungrouped user at the issuer. It changes neither the search engine nor the ingress matcher. Both people use their original handoffs, change their passwords, set up TOTP and verify mail in their own private inboxes. The driver requires the successful OAuth callback in each context before scoring admission.

| Check | Observed on both fresh sites |
| --- | --- |
| Reader types `otter` and submits the visible form | HTTP 200; exactly **Otter astronomy** → `https://example.invalid/fixture/stars` and **Otter habitat** → `https://example.invalid/fixture/otter`. The links are read, never followed. |
| Reader submits a run-unique no-match string | HTTP 200, a visible no-results message and no result entries. |
| Reader requests CSV from the same browser session | 403. Supplemental format-policy check, not a replacement for either UI search. |
| Verified visitor opens the search entry and directly navigates to `/search?q=otter` | Both navigations receive 403; no result renders. Anonymous redirects or a failed login do not count. |

Run from the repository root with local KVM, QEMU/OVMF, Chromium, NSS `certutil` and the [shared Playwright dependency](../seafile/package-lock.json) installed. Choose a not-yet-existing output path for the build and an existing private directory for scratch:

```sh
image/build-profile.sh image release/p0-qual-searxng.json "$OCI_DIR" "$OUTPUT" "$DEBIAN_BASE_TAR" 1780000000
PW_JOURNEY_SITE=scoped-arpa PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/searxng/run.py "$OUTPUT/p0-debian13.qcow2" "$SCRATCH"
```

Each invocation uses a read-only OS image, a fresh writable site disk, private verification mail and ordinary TLS against the site's own CAs. The guest network has no public egress. Scratch state, actor credentials and browser profiles are disposed of on exit.

**Measured:** QCOW2 SHA-256 `277ffd40b90e5026852352af3ccc1421df40553df31499c9ef217f6c91229055`; Chromium 153.0.8010.52, Playwright Core 1.63.0. VM ready in **145 / 143 s**, browser journey **4.5 / 4.5 s**, runner exits **0 / 0**. An earlier image stopped at mail initialization because it did not admit the two additional mailbox slots. A subsequent driver attempt did not recognize a bodyless 403; neither attempt counts.

This measures HTML search, format refusal and group exclusion on the private fixture only. It is not evidence for a public engine, Android client, cold recovery or whole-release qualification.

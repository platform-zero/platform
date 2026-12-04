# Why the Full-7 UI pass count is stalled

> **Historical record (through `c4326ad`).** The UI cases and commands below are retired. For current checks, see [the qualification README](../README.md).

**Finding:** the 48 selected rows are a specification, not a queue of 48 runnable Debian tests. There are two independent problems: no standard UI dispatch for this appliance, and expensive fresh boots that are not reliably getting to a usable graph. Fixing either alone would leave genuine application-policy and test-data blockers. No private site/disk contents or new enrollment were used in this analysis.

Follow-up: [Valkey's fresh full-graph startup test](valkey-full7-startup.md) verified cache readiness and its ACL under revised ordering, not recovery of the entire graph.

Subsequent browser repair: the [scoped appliance executor](appliance-playwright.md) can select the Keycloak WEB row without pretending the VM is a historical portable generation. The 48 refusals below refer to the old portable dispatch. This change has not produced a two-phase appliance pass.

## 1. What can actually produce a counted result?

I joined `release/p0-canonical-full.json` to `qualification/cases/manifest.json` on service ID and selected BROWSER, API34 and API36: 26 + 11 + 11. All use `scripts/qualified-runner.py`. In an **offline check of the actual `selected_case_url()` function**, each of the 48 rows with a portable binding was refused as an unsupported route/adapter. The headless OpenBao endpoint was admitted by the same function as a positive control. This exercised only the route gate; it did not launch a test or qualify OpenBao. The Kotlin owner selector also explicitly limits portable dispatch to headless OpenBao (`Coverage.selectPortableCase`). Nonportable execution uses the historical manifest URL; **0/48 literal UI hosts** match the 45 host names in Full-7's compiled Caddy routes. Some are different *services* after a naive suffix swap: historical SearXNG selects `search`, but guest `search` is OpenSearch and SearXNG is `websearch`.

The guest witnesses *can* independently drive real clients. They do not implicitly supply the case executor's binding to the approved route, original actors, retained INSTALL observation and stopped-source RESTORE. For instance, the default Keycloak lifecycle proves token/UserInfo continuity if successful; the selected browser adapter requires rendered identity, fixes the historical login name to `owner` (the guest test policy commissions `labowner`), and its restore verifier reads historical generation custody. Changing DNS cannot reconcile those contracts. The optional guest account-DOM check is distinct. The Jellyfin appliance probe can at most prove public server selection. The manifest requires the original item, playback and restricted-account denial. **Even perfectly successful prerequisite probes would not turn these into 48 runnable or passing cases.**

## 2. What actually stopped on the appliance?

- **Browser site:** about **71 minutes**, from wrapper start to exit 1. Last stage `issuer`; no subject, handoff, first-use intent or result. The host allows 50 minutes for first handoff and then up to 20 minutes for native initializers to settle on failure. This was not 71 minutes spent logging in. That site did not have the later per-predicate trace; the exact failing predicate is unknown. Search was conditional on identity success and did not start.
- **Independent native site:** clean unclaimed refusal; then 26 graph services ready, 40 initializers completed, **12 failed, 46 dependency-blocked, 11 still pending** at the commissioning deadline. Site preparation had completed. The host received all 305 file rows, 304 OK and the native RSS output missing. Issuer HTTPS, owner DB, anonymous denial and the qBittorrent session verified. The combined readiness/history gate stopped the run: no reboot, recovery or historical-sample comparison. Do not use this site's issuer response to explain the browser site's wait.

I joined each `blocked` COM2 unit to the transitive `Requires=` relationships in the **compiled** `.container` files and intersected its ancestors with the final `failed` set (not `After=` edges or log keyword guesses). The rows below partition all 46; there is no double counting.

| Failed ancestors among those dependencies | Blocked units |
|---|---:|
| Valkey alone, including the auth gateway | 27 |
| One or more of Huly Cockroach, Elastic, Redpanda | 14 |
| Memcached alone | 2 |
| OpenSearch alone | 1 |
| DoneTick actor initializer alone | 1 |
| Both Alice and Bob workers | 1 |

Thus **46 does not mean 46 independent product defects**. For example, Keycloak, Caddy and SearXNG were `ready` on this site, but the gateway they need for a protected search was `blocked`. Valkey is not a hard prerequisite of Caddy/Keycloak issuer discovery. All 12 failed units are configured with `Restart=no`. A longer overall observer timeout might let *pending* jobs settle; it will not restart those failed units, undo dependency failures or safely replay an uncertain initializer.

## 3. Most likely place to investigate the native failures

All **11 failed daemons** had a `timeout` reason, systemd `Result=exit-code`, and an `ExecStartPost` calling the shared `guest-ready` probe (10 exec, one HTTP). That helper has a 180-second readiness window and a five-second bound on Podman exec/inspect calls; the unit start timeout is 720 seconds. The first failure notices followed progress sample 41; sample 35 was the first that saw site preparation complete (nominal reporting interval: 30 s). The twelfth failure, DoneTick's one-shot, had a `connection` reason, not a proven readiness timeout.

| Compared on fresh commissioning | Passing Full-5 | Failed Full-7 |
|---|---:|---:|
| Time from commissioned serial log creation to last write | 15m 43s | 30m 37s |
| First progress sample with site preparation active | 21st | 35th |
| Host device holding release and writable site in that run | same nonrotating device | same rotating device |

Byte comparison of the public bundles: identical 61 image-ID rows, 135-service list, 56-initializer plan, 305-input manifest, all 209 unit-directory files and all 88 release inputs. Of 135 site templates, only `caddy.json` and `identity-realm.json` changed. The selected Valkey health principal also passed PING in a separate fresh Full-7 component fixture. **Cold-start contention or probe deadlines are a stronger first lead than eleven unrelated changed daemon configs.** This is not a causal storage benchmark: image, host workload and observer differed; journal `timeout` is a coarse classifier. There is no measurement in the failed boot separating a delayed engine command from an unhealthy application. The observation deadline itself did not *cause* the twelve earlier failures.

## 4. What would still block a case on a healthy boot?

- **Policy/behavior:** with the real gateway, a ready Valkey and two fresh component identities, the SearXNG route reached Keycloak but failed `invalid_scope` before issuing a code. The edge asks for `profile email`; those scopes are absent. A scratch candidate got past that stage but was denied on genuinely unverified email. Twelve of the 26 browser products own an AUTH/GROUP route in the selected graph; this identifies shared exposure, not twelve observed identical failures. Separately, Keycloak's stock profile API returned 401 even after successful account-console token exchange and original UserInfo. A scope mapping is not an owner role grant.
- **Test prerequisites:** Jellyfin intentionally leaves the wizard incomplete and lacks the original media and restricted account; ntfy's closed guest has no authorized subscription actors; DoneTick deliberately disables the two outsider inputs. A TLS handshake, original-owner read or anonymous denial cannot supply a distinct authenticated outsider. Some other cases have different requirements; use the selected adapter, not a blanket rule that every case needs two accounts.
- **Feedback loop:** the named Keycloak lifecycle verifies **all 56** initializer receipts/states before accepting a phase. This protects the release claim but couples even a browser diagnostic to unrelated startup failures. On the native site only 40 completed. Meanwhile, repairing offline suites and emulator launch checks does not exercise the missing dispatch or RESTORE. The 16 commits from `ae54378` (excluded) through `7977b1d` changed qualification, witness/observer code or documentation, not appliance runtime sources. Several fixed real false positives, but none changed the release gateway policy or provided a guest UI case dispatch. The [455 green offline tests](full-7-ui.md) and a red UI count are compatible.

## Next two discriminating checks

1. **Prove a case is executable before reserving a full boot.** Start with one browser row. Keycloak has a sanctioned original owner and an empty-context denial without needing a second account. Establish its exact UI success predicate under the intended policy in the small real-component setup, and bind that one case in the existing executor to the guest origin, custody and independent recovery evidence. If the intended policy does not permit the required UI, record that conflict before spending another lifecycle. Do not substitute UserInfo for rendered identity, relax TLS, issue roles or mark mail verified to force a pass.
2. **On the next independent diagnostic boot, concentrate on Valkey.** Record only bounded elapsed times and enums for preparation, Valkey process start and health: engine call deadline vs native probe rejection vs container exit. Compare with the same Full-7 image, resources and blank-site policy, changing one storage/load variable at a time if capacity permits. Preserve the existing readiness predicates and one-use fences. This can distinguish a scheduling problem from a service fault; another uninstrumented full run cannot reliably do so. A diagnostic success remains distinct from a release pass.

Evidence sources: `image/{test-commission-ovmf.py,test-private-browser-transport.py,guest/guest-ready.sh,tests/commission-observer.sh}`, `qualification/{cases/manifest.json,scripts/qualified-runner.py,runners/keycloak-browser.py,runners/jellyfin-android.py}`, `qualification/src/main/kotlin/net/datamancy/acceptance/{Coverage,QualifiedCaseExecutor}.kt`, the Full-5 and Full-7 public bundles and their filtered `commissioned.serial.log` records. See [Full-7 observations](full-7-ui.md), [Full-5 lifecycle](full-5-witness.md) and the [per-product prerequisites](guest-journey-gaps.md).

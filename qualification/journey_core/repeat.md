# DRY journey pilot — DoneTick and Prometheus (Web only)

The Services CA fresh command `--mode direct --journey donetick.complete-task` runs the direct assignment reader twice on the task from the ordinary client journey, after its attribution and denial assertions. The isolated client namespace has a dummy carrier but no default route. The original paired-reader procedure below remains independent pending integrated parity.

This is a **non-scoring disposable** test of returning-session reads, not a production runner or release shortcut. The key test is two complete passes on **one** site, not two independent sites with newly seeded data.

- **DoneTick:** the ordinary owner and assignee join the same test circle, assign a daily task and complete it **once**. Before completion we retain the task handle, assigned user's ID and expected next due time (original due + one day). Both reads must see that title in the UI and exactly that assignee and due time in the UI's own successful detail response.
- **Prometheus:** an operator signs in through the private gateway and selects a fixed, bounded historical range of the server's own CPU series. Both reads must show the original labels and timestamp/value pairs in the query response **and** visible table. This is not a new scrape/freshness claim. There is no native/direct user route.

`returning.py` prepares both fixtures before pass 1, then orders each pass DoneTick → Prometheus. A separate small, issuer-free VM runs the same DoneTick readback under native login; it cannot share a deployment with the SSO profile. Each read starts a **new browser context**, using only already-issued app state held in the worker's memory. Setup pages close before pass 1. The read worker doesn't re-enroll, sign in again or recreate the fixture. A missing session/resource fails the read. It never retries the completion. Unlike release journeys, this PoC does not claim outsider denial, independent phone completion, logout, or a two-site qualification.

## Observed on 14 December 2026 (non-scoring)

| Profile | Real browser result | Local receipt and SHA-256 |
|---|---|---|
| Integrated SSO, image `65a8134d…` | One disposable site `581471a6-331d-47a9-b323-fc54e33a9679`, both cases prepared once, then **DoneTick + Prometheus twice**. Guest ready at 932.4s, shutdown requested at 959.1s, clean at 1099.4s. | `/mnt/lab_debian/p0-poc-sso2.eeAkLMZP/poc.json` · `d4c41f5e6a3f555bd25d304077b1290a12b6273c85c6c5c1133bcb6d9958dbf5` |
| Small direct, image `43f9313c…` | Separate issuer-free site, one DoneTick fixture, two successful reads, clean exit. | `/mnt/lab_debian/p0-poc-direct6.TQfHqvxL/poc.json` · `029a003364e1aa9c9f606c2e27ba67d44d63fedb116a3dcf0f5cca16ee3de73d` |

The two successful runs used identical JS drivers and readbacks. The small-direct namespace setup changed independently of the integrated path. Earlier attempts that lacked the required domain leaf device or stopped in the DoneTick editor are not passes. These results cover short-lived session reuse, **not** reauthentication after expiry, domain publication or live access.

## Code boundaries

| Layer | Source | Responsibility |
|---|---|---|
| App-owned behavior | `../journeys/{donetick,prometheus}/readback.cjs` | UI action, response and values. Same code imported by the original Web driver and by the pilot. No lab login, VM lifecycle, production hostname or live switch. |
| App definition | `../journeys/{donetick,prometheus}/{journey.json,pilot.cjs}` | The registry owns the IDs and effects. The app exposes a setup adapter and a restricted read interface with no setup method. |
| Profile | `../journey_core/profiles.json`, `profiles.cjs` | The same [offline policy](../journey_core/README.md) binds planner and worker to approved route/origin combinations. No arbitrary URL override. |
| Read/fixture adapters | `read-pass.cjs`, `worker.cjs`, `returning.py` | Close setup contexts, open clean readers, block other origins/writes, discard credentials, collect fixed results. The only allowed query POST is Prometheus's read endpoint with the expected expression. |

Executable profiles: `small-direct` (DoneTick only), `integrated-sso` (both, via **private forwards**: DoneTick and the issuer use the managed domain leaf, Prometheus stays on the private edge). `live-repeat` supports **planning only**: public DoneTick read and private Prometheus read; no first-use or write. The CLI cannot attach to a running site. Scoped SSO, public-domain transport, Android and the other apps are not part of this pilot. Don't turn the browser request filter alone into a production security boundary. A real live adapter would also need explicit site/actor/canary authorization, ordinary DNS/TLS, route checks and bounded session effects.

## Reproduce

Requires a compatible pinned read-only-root Debian image, KVM, OVMF, the [browser prerequisites](../journeys/seafile/README.md), and an empty owner-only SSD scratch directory with 178 GiB free. `integrated-sso` permits only the reviewed read-only `65a8134d…` cumulative image. The pinned DoneTick backend's guest guard requires the real managed guest leaf link, so the fixture verifies the existing exact-SAN chain and its CRL and provisions the leaf through the normal ephemeral channel. No certificate issuance. The fixture uses the existing grow-only 8 GiB memory controller; existing commissioning and fixture ownership rules still apply. The browser cannot reach public DNS or the Internet. The network namespace has no default route. Alongside loopback, the full-stack fixture uses its private tap. The small VM has no RTC NIC, so its namespace uses a local dummy interface with a single documentation address instead. Chromium would otherwise report offline and DoneTick can queue a write locally instead of submitting it. The test requires a real backend response, not an offline save. No external listener, production VM or APKs are used.

Both profiles require an exclusive disposable VM lifecycle. Reserve both slots nonblockingly and reject active or indeterminate QEMU state **before hashing**. The canonical image must be owned, immutable to ordinary writes and single-link. Hash once under a kernel read lease, rewind and pass that descriptor to QEMU. Check the path, inode, security metadata and retained lease again on exit. The direct pin authenticates bytes only; it cannot authorize leaf custody.

```sh
node --test qualification/journey_core/test-pilot.cjs
python3 -IB -m unittest discover -s qualification/journey_core
# Run serially, with a NEW empty mode-0700 directory for each profile.
bash qualification/journey_core/private-lan.sh integrated-sso "$sso_image" "$sso_scratch" --sha256 "$sso_pin" --crl "$leaf_crl"
bash qualification/journey_core/private-lan.sh small-direct "$direct_image" "$direct_scratch" --sha256 "$direct_pin"
```

The launcher creates its own user and network namespaces, configures only the private interfaces, then drops capabilities. Never invoke with sudo.

Use `python3 -IB qualification/journey_core/plan.py integrated-sso --reads` for the setup and repeat plan. To select one supported reader, append e.g. `--read prometheus.read-window` to the integrated pilot command. Unknown, duplicate or unsupported IDs are refused before a guest starts. Handles are process-local; a failed read consumes the grant rather than calling setup or retrying.

On integrated SSO, both readers keep only the original gateway cookie; DoneTick also needs its own app storage. The direct profile uses no gateway. Reads stop before the gateway can refresh at one minute. Redirects, cookie replacement, clock reversal or expiry fail the pilot without a new login.

Inspect `<scratch>/poc.json`. `prepared` records successful first-use setup once, `passes` records observed app readbacks by pass. A pass is recorded only after all assertions in that app read finish. Top-level `passed` requires both passes and orderly VM shutdown. It is deliberately not `evidence/result.json` and must not be used by `release_receipt.py`. The existing qualification and Android wrappers remain separate; this pilot does not modify their scores or grant approval to run on production.

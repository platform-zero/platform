# Shared-site SSO qualification

This runner executes the catalog's 32 supported Web, Web importer, and stock Android cases serially on one private Debian site without resetting the site. It repeats the sequence on a second fresh site from the same SHA-256-pinned image. The smaller disposable product stacks remain the fast baseline.

For development, [plan the affected behavior IDs](../journey_core/README.md) first. Use `--targeted-diagnostic --all-cases` for a single clean install with the 32 ordered clients, or `--targeted-diagnostic --case ID` (repeat `--case` as needed) for an explicit subset. Both require `--media-actors --rtc`; use `--elastic-base-gib 8`. Only selected actors get a handoff, and only selected phone clients need APKs. Both modes record `diagnostic-progress.jsonl` during the run and `diagnostic.json` after teardown, never a pair result. Supplying IDs without diagnostic mode, mixing `--case` with `--all-cases`, or selecting two first uses of the same actor is rejected. Keep the registry, release selection, auth catalog and selected `fragment.yaml` inputs together when staging a runner.

Add `--screenshots` to an explicit `--targeted-diagnostic --all-cases` or `--targeted-diagnostic --case ID` run for manual review. The selected app chooses one checkpoint, not a timed or failure capture. Web cases use the authenticated application viewport. Phone cases use the foreground stock app on its own emulator, **not** the paired browser. Screenshots are private test data, including synthetic messages and records. Keep the mode-0700 run directory private. `screenshots/` contains only numbered PNGs; the diagnostic row records the relative path, source, dimensions and SHA-256. Missing images are reported as null and make the requested review incomplete, independently of journey status. A screenshot can precede a later failure and does not prove an assertion. No release, live, idle-enrollment or default capture.

Build and commission for exactly one authentication mode. The shared-site runner requires SSO and an image with the matching fixed commissioning profile. Use the private LAN wrapper for WebRTC and stock Android, an operator-owned mode-0700 scratch directory, the reviewed APKs, and an explicit verified image hash. See `run.py --help` and [boot supervision](BOOT-SUPERVISION.md) for the runner interface and fixed startup deadlines. Never use a production site.

For the cumulative media/terminal profile use `--elastic-base-gib 8`. There is **no up-front host RAM admission gate** in elastic mode. The guest starts at 8 GiB; below 2 GiB guest `MemAvailable`, the controller adds 2 GiB up to 32 GiB, only if live host `MemAvailable` after the requested growth would retain 8 GiB. Growth is verified in QMP and Debian. Both modes keep 178 GiB scratch admission and run sites serially. The older fixed mode still requires 40 GiB host `MemAvailable` at launch. An observed boot size does not predict peak during journeys. Per-site memory receipts show window lows, growth, swap and OOM checks across boot and client activity.

The runner owns lifecycle and handoff custody. Journeys own stock client actions, independent readback and denials. A site is not qualified by a successful compile, render, boot, handoff, or callback. A pass requires 32 observed rows on **each** of two distinct guest-issued UUIDs with clean shutdown, on one pin. Do not pool sites, pins, or scoped results. Neither the full-stack runner nor its receipts change the canonical Debian baseline.

The [disposable domain infrastructure launcher](../../image/domain/README.md) does not dispatch client journeys. `run.py --public-domain BIND_IPV4 PUBLIC_IPV4 ROUTER_PEER --public-crl CRL` is the separate SSO qualification transport. It uses the real names, managed leaf and exact temporary DNS leases; clients remain isolated and the one-use ClientHello relay tests the public IPv4 reflection path. Receipts are explicitly same-link (`offLan: false`), not ordinary off-LAN access. Use only during an authorized test window. A complete TLS/issuer/route preflight is mandatory. Verification mail, operator-only routes and RTC media stay on their separate private transports. qBittorrent runs last, after public ingress and DNS withdrawal, old-forward closure and NIC detach. An independently routed ordinary-client check is required to verify a later Internet deployment; successful discovery cannot fill a missing case. `--boot-only` and `--targeted-diagnostic` never produce qualification receipts.

For an authorized full real-domain run, use a new private scratch directory and the cumulative SSO image, pin, and currently valid signed CRL for its managed leaf. Set `RTC_DRIVER_PYTHON` to the test interpreter with `grpc` and `grpc_tools` for the stock Android audio witness:

```sh
sudo --preserve-env=ANDROID_HOME,RTC_DRIVER_PYTHON unshare -n -- bash \
  qualification/journeys/livekit/private-lan.sh --full-stack-sso \
  "$image" "$scratch" "$apk_dir" --media-actors --elastic-base-gib 8 \
  --sha256 "$pin" --public-domain "$bind_ipv4" "$public_ipv4" "$router_peer" \
  --public-crl "$signed_der_crl"
```

Read `evidence/result.json` alongside each `boot-site-N.jsonl`, `memory-site-N.jsonl`,
and bounded relay transcript. The public pair also checks the stopped raw `P0SITE`
for a clean ext4 envelope after ACPI shutdown and QEMU release. A `guest-ready` or
`shutdown-clean` observation does not score cases. On a changed image or incompatible commissioning profile, do not
reuse a result or a site disk. Resolve the reason for failure before another full
qualification. Do not use this relay for persistent access.

## Ordinary LAN hairpin (disposable development only)

For this authorized LAN only, change the wrapper above to `unshare -nm --propagation private` and append `--ordinary-hairpin --targeted-diagnostic --all-cases --screenshots`. This **replaces** the client relay, not the appliance's server-side forward to guest Caddy. Chromium uses no resolver mappings for the LAN cases. The stock emulator uses its normal DNS, without an Android DNS server, TLS shim or CA installation. The six private consumer journeys use private-only aliases in the isolated mount namespace and the same public issuer as the other journeys. The terminal qBittorrent bridge remains a separate NIC-free case.

During the authorized temporary DNS window a disposable DHCP interface on `br0` reaches the ordinary LAN resolver, the public IP on TCP 443 and the CA revocation endpoint only. No host route or firewall edits. The listener requires an exact, one-use kernel match to a recent connection originating inside this namespace; a rewriting router address alone is never trusted. Routers that strip the required TCP metadata fail closed. No client TLS registration. Loopback cannot reach the public edge and the public listener refuses private SNI. ServerHello witnesses still have to advance per case. DNS removal, DHCP release and closure of both listeners precede terminal detach. Never reuse this window or its temporary server-side access checks for production.

Read `diagnostic.json` only after clean shutdown. Require `transport: ordinary-hairpin`, `offLan: false`, and inspect `hairpinHosts` and `privateHosts` separately. This is neither a pair receipt nor an independent WAN test. A disposable network control, a fresh screenshot or a TLS check is not a successful journey.

### Single-site development result (14 December 2026)

`hairpin5` observed all 32 ordered cases on one fresh site (`17f8ce62-975d-4b02-9cc3-51eb7848faf8`). Twenty-five used public application names via LAN reflection, six kept their consumer private and reached the public issuer, and qBittorrent ran last without a NIC. The run used normal client DNS and trust, not the controlled client relay. The stopped site passed its ext4 check; the temporary listener closed and both DNS baseline digests matched. No results from earlier attempts were included.

- Image SHA-256: `65a8134d1ebef6082af6a9e89a9f1bd2ba1d771bcefc90a574797bdf3b05ae43`
- Runner SHA-256: `b15cf0bdda410ee53fd3196fd1891d9fbd190fb7b620a9098d141e9da1eea01c`
- Diagnostic SHA-256: `7f2d14619582c0131d58d766ca6f657992f8dad3ec3cccfe667078231a52018c`

The local run directory `/mnt/stack/p0-dev.zZRs1GCR/` contains `diagnostic.json`, `screenshots/` and the private offline `review.html`. The 26 Playwright frames (including the importer) and six foreground stock Android frames are for inspection only. This was a disposable install with first-use fixtures, **not** returning-session coverage, two-site release qualification, cutover or off-LAN verification.

## Cold edge lifecycle

A cold full-stack candidate lost both the private HTTPS forward and the
reflected TLS path. Guest-local probes reproduced the failure without DNS or a
public listener. At about 193 seconds after edge readiness, systemd stopped
`p0-domain-link` (SIGTERM) while `p0-appliance` was restarting and the private
Caddy remained active. When the leaf-link service came back, it refused at
`NETWORK`; the previous setup tried to add the same address on every start.
The narrow direct scope and a controlled full-stack restart stayed healthy beyond
this interval. Neither is a fresh-site qualification pass.

The edge unit orders after initial `p0-appliance` startup but now requires only
site preparation and private Caddy. NIC setup accepts its already-configured
exact IP, not a substitute or extra address. The qualification runner still
requires full guest readiness and independently verifies the production leaf,
issuer, application routes and per-case outcomes. A fresh no-publication
control on `4a52206a0230d098af7a77227213742c90e347dbb0299383d1649d1dc8fd23be`
kept the host's private TLS forward verified for 402.8 seconds and shut down
cleanly. That control did not exercise DNS propagation or a scored client
journey. On the later `7be8f078ba1ea5f8aa1d318d6512396ffeba4ad01c9e6f1cc5e7fe9219169d83`
fresh-site attempt, both private TLS controls remained verified before, during
and after 316.9 seconds of publication/propagation. Reflected preflight then
verified all 23 SNI names, issuer discovery/JWKS and admin exclusions, with
167,416 bytes returned from the guest forward over 28 preflight connections.
This is same-link evidence only. It neither scores a client journey nor
supplies any result for the second site.

## Home Assistant proxy commissioning

A stopped disposable site confirmed that Core migrated the fixed Caddy `/32`
into a *pending* HTTP slot. Five minutes later the unconfirmed trial reverted
and Core restarted with forwarding disabled. The same pinned Caddy peer then
received 400 with forwarding headers and 200 without them; a live service and
successful TLS were not proof of usable HTTPS. See the [SSO initializer](../../graph/resources/fragments/v3/homeassistant/r1/oidc-init.py).
It now commissions the exact policy in Core's stable store on an empty volume,
without trusting a wider network or changing user/session evidence. The repair
still needs real-domain client qualification on its own image pin; never rewrite
an existing site's HTTP configuration or reuse its result.

## Recorded boundary

| Image | Site | Auth | Observed | Blocked | Failed | Lifecycle |
|---|---|---|---:|---:|---:|---|
| FULLSSO9 | `f68f1018-5bb3-426d-ac9e-15ec36d06edb` | SSO | 20 | 5 | 7 | clean |
| FULLSSO9 | `c6cf7567-5e0d-4f7b-a067-a3ee27ad93e8` | SSO | 20 | 5 | 7 | clean |

FULLSSO9 image SHA-256: `0073279fb3a80e5e2dca9b8d237df5d570f84db624203d8ee376bdef69e32e99`. Both sites had identical outcomes. Blocked: DoneTick Web, Jellyfin Web and Android (site-owner), JupyterHub Web (shared first use), and qBittorrent Web (private transport). Failed: ERPNext Web and both Home Assistant clients before handoff; Planka Web and LiveKit Android at client exit; Seafile Web at native share grant and SOGo Web at independent readback. Element Android, Mastodon Android and SeaDroid were observed on both sites.

The corrected successor, SHA-256 `d4a4e5dd568115d25c1d35561b22193f0e11858b2fd700f5da6ec69c55f803f8`, also finished an incomplete pair:

| Site | Auth | Observed | Blocked | Failed | Lifecycle |
|---|---|---:|---:|---:|---|
| `07e58b8a-ea6d-42b2-ad11-80309be20b1e` | SSO | 24 | 3 | 5 | clean |
| `284f95b7-3bc0-4264-a9a9-018249521143` | SSO | 25 | 3 | 4 | clean |

DoneTick Web, ERPNext Web, Jupyter Notebook Web, JupyterHub Web, and LiveKit stock Android were observed on both sites. SOGo Web failed at independent readback on site 1 but was observed on site 2. Both Home Assistant handoffs still failed. Planka Web stopped at `setup-actor` and Seafile Web at `grant-readback` on both. Both Jellyfin clients and qBittorrent remained blocked. No full-stack image is qualified or promoted by these receipts.

On `7be8f078ba1ea5f8aa1d318d6512396ffeba4ad01c9e6f1cc5e7fe9219169d83`,
site `057f80ed-b3d0-4cd1-b09b-7049426a15b5` observed **30/32** and shut down
cleanly (ACPI and stopped P0SITE check). The misses were Companion `welcome`
and Jellyfin Android `phone-server-submit`; both Web journeys, Element X,
LiveKit Android and terminal NIC-free qBittorrent were observed on this site.
There was no second site. The 8 GiB base gained one 2 GiB QMP/Debian increment;
minimum sampled available memory during client dispatch was 2,211,396 KiB, with
no guest swap or OOM. A repeat needs its own two clean, unpooled case sets.

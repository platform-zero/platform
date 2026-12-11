# qBittorrent: one original file from one private peer

**Passed on two fresh disposable Debian sites through the stock qBittorrent Web UI.** The [scoped selection](../../../release/p0-qual-qbittorrent.json) built an uncommissioned QCOW2 with SHA-256 `ae98517c2791bf8da823e930d4ab36f1697d3b4827e18cb69f41484bbc0eb1e7`. The bundle input check passed; the transfer network is internal and the notice remains a site policy slot, not an acceptance baked into the image.

`web.cjs` contains the receiver-side Web UI actions and the gateway-only session check. Its fixture validator was checked offline against a randomly generated 128 KiB payload from `image/tests/qbittorrent-actor.py`; it rejected a mismatched infohash, extra metainfo and a public peer address. This is not transfer evidence.

The operator acknowledged [qBittorrent 5.3.0's notice](https://github.com/qbittorrent/qBittorrent/blob/release-5.3.0/src/app/legalnotice.cpp) and requested that future stack startups remember that decision. The harness uses the [same operator-local preference](../../../image/commissioning.md) as normal policy generation. `--qbittorrent-private-peer` itself is not acceptance and is never implied by it.

Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/qbittorrent/run.py "$image" "$private_scratch"` per fresh site. The guest has **no network card**. Host loopback and virtio-vsock carry HTTPS and verification IMAPS to fixed guest destinations; TLS terminates at the original endpoints. No BitTorrent port is forwarded. The temporary seeder uses the receiver's selected image on the internal transfer network alone. Only the seeder gets a fixture API import. The browser must import on the receiver and add the isolated peer through the Web UI. Require visible 100% completion, a matching independent guest-volume SHA-256, seeder cleanup and a separately authenticated gateway-only session getting 403 for the exact infohash. Not reboot, recovery or Android evidence.

## Evidence

Chromium `153.0.8010.52`, Playwright Core `1.63.0`, qBittorrent `5.3.0`. In both runs a unique 131,072-byte file reached **100%** in its infohash-specific UI row, the receiver's downloaded bytes matched the original, the temporary seeder was removed, and the fresh gateway-only context received **403** on that torrent query. Neither session reused another's native SID.

| Fresh run | VM ready | Infohash | Original and received SHA-256 | Exit |
|---|---:|---|---|---:|
| 3 | 88.0 s | `d38b3c0b8c79cb8a27b739a4dc9a83d357df57d5` | `5258db9e9f051c4728a14b429baa6c19ad7e701612677086e9dfdf3cc0742874` | 0 |
| 4 | 88.0 s | `e6f771072cf87f7ffa03e55b6d724ad9ed5ca9c8` | `570307bfc5cc36d618beb03c022c80da9006bdfe66e219aa2b909db04fd9175b` | 0 |

The first two sites stopped before seeder creation: systemd's filtered unit-file listing returned a nonzero exit for an absent peer service. They are **not** passes. The observer now requires a successful full listing containing the appliance unit, then filters for peer units. No guest network, access policy, or release image change was needed. All disposable site disks and browser credentials were discarded.

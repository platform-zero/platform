# Generated qBittorrent operator qualification

## Native direct API

[Selection](stack-direct.json), Debian SHA-256 `b365d123dba6788fbf6e100df393f287ac34c9e49ac68b6ec24692fe4f6f0e33`. The issuer-free `qbittorrent-native` route exposes the shipped Web API, not the browser gateway. Verified TLS terminates at Caddy; its Basic credential is stripped before qBittorrent, which separately issues a native SID through the stock form API. No NIC, seeder, tracker, or transfer. The pinned notice acknowledgement is unchanged.

| Fresh site (`native-session.OBYBG6zg`) | Ready | Created and read back by a second SID | Denials: anonymous, Basic-only read/delete | Exit |
|---|---:|---|---|---:|
| 1 | 16 s | `handoff-253964494f50dd44` | 401, 403/403 | 0 |
| 2 | 12 s | `handoff-ace8e2ac90772ed8` | 401, 403/403 | 0 |

The read-only control verified the tag was unchanged after the denied delete. The operator then removed it, the second session verified absence, and the stock logout refused the former SID. Both sites and credentials were removed. Input bindings passed. Excluded pilots stopped at an overly strict guest-interface assertion and an outdated login response assumption; neither was a pass.

Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/qbittorrent/run.py --direct IMAGE PRIVATE_SSD_SCRATCH`. Receipts: `/mnt/media/p0-qualification-scratch/qbt-auth.m3COXx7K/`. This is not the [historical private transfer](README.md).

## SSO WebUI admission and native tag API

[Selection](stack-sso.json), Debian SHA-256 `8df412aa0244ac914d3ce7ce9fdc12520e6741ae8022a32120d4e3d26f114553`. The dedicated `qbittorrent-web` client uses exact `/p0/qbt/callback`, verified issuer TLS, S256, a single-use browser transaction, and go-oidc RS256/audience/nonce checks. It admits only the commissioned issuer UUID of this site's single native operator. In that callback's upstream request the private bridge provides the server-held native credential to the stock app over a dedicated guest-only network. qBittorrent creates a **new SID in that response**; the bridge does not pre-login, pool, or reuse a SID. The user never enters a native password. Public Basic/Bearer headers and password login are denied and the separate native API authority is absent. This is owned session translation, not built-in qBittorrent OIDC or multi-user authorization.

| Fresh site (`oidc-tags.LAfwY1UO`) | Ready | Created and independently read back | Refusals: callback, read, delete, password | Exit |
|---|---:|---|---|---:|
| 1 | 72.5 s | `handoff-32b26347fc509bd3` | 403/403/403/403 | 0 |
| 2 | 74.5 s | `handoff-b58c49245428864e` | 403/403/403/403 | 0 |

Stock Chromium entered the native WebUI and used the shipped tag API. After native sign-out, warm issuer login returned without another password POST and created a fresh native session that read the unchanged tag. Issuer sign-out did not end that native session; it still removed the tag and verified absence. Native logout then denied resource access and re-entry challenged at the issuer. Both sites shut down and disposable writes were removed. No peers or transfer. `oidc-build.KRBpzvJp/site1` timed out on a visual tag selector and is not scored. The Go state/callback/cookie tests, guest graph tests, commissioning, and bundle bindings passed. Use the direct command with `--sso`.

Bridge: Go 1.25.12, binary SHA-256 `10b89001ab57994bd1324c099e5862989d3bd0f9ab5b1e0db4ace59fdf45f4a9`, OCI manifest `0335adb403932610d86eeed4e30d252b0078ee594f93b0d23196d0a6f03f74a7`, config `1a37e911a45e4487d9a6b632d50fc2d8b3f7a876c5449e5087435e9c00d738d8`. [Source and packer](../../../graph/components/qbittorrent/sso/).

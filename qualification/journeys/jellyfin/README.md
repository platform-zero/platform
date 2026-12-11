# Jellyfin playback and resume

For the generated issuer-free Web and stock Android runs, see [generated stacks](GENERATED-STACKS.md). This page records the historical image runs.

**Browser gate passed on two consecutive fresh sites on the [local server candidate](../../../graph/components/jellyfin/oci/README.md).** The member played red, sought to blue, stopped, then resumed blue in a new browser session. The separately signed-in visitor had playback and downloading enabled but no library grant. The server refused delivery with **404** both times. The fixture requires the candidate's running image ID before commissioning; it does not run the delivery check against the original image.

| Fresh candidate site | VM ready | Member stopped / resumed (s) | Resumed RGB | Visitor |
|---|---:|---:|---|---:|
| 1 | 145 s | 152.647 / 152.536 | `[0,0,253]` | 404 |
| 2 | 135 s | 152.647 / 152.539 | `[0,0,253]` | 404 |

QCOW2 SHA-256 `e9d90665d5b3e0e8e8cab14c0d890f4b02f7d475dc8738c48b9274b4a7558039`. Earlier sign-in timeouts did not count. These results cover the local clip served through the canonical private route, not every media or download path.

The [scoped selection](../../../release/p0-qual-jellyfin.json) uses the canonical Jellyfin r1 fragment and private Caddy route. `run.py IMAGE SCRATCH` allocates a new private writable site. First-use preparation is separate from scored playback: it generates a seven-minute synthetic clip (never host media), completes the native wizard, disables remote access, port mapping and plugin repositories, registers one local library, and reads back the two non-admin users' folder policies. Neither actor is the setup administrator. No media session or credential is transferred between actors. The default three-second native tone is unchanged.

## Stock Android → fresh browser: two consecutive passes

`run.py IMAGE SCRATCH --apk /path/to/jellyfin-android-v2.7.3-libre-release.apk` checks the APK digest and signer, runs the browser gate, then boots a **second fresh site** and a blank API 34 x86_64 emulator. Use the [Android host prerequisites](../seafile/ANDROID.md), with `ANDROID_HOME` set and `/usr/sbin` on `PATH`. No APK edits, TLS exceptions or shared sessions. Android Settings imports only the new site's public edge CA; stock Jellyfin signs in as the member and plays through the private route. No browser plays the clip on this second site until after the phone stops.

| Pair | VM ready: Web / phone | Paused (s) | Sought to (s) | Phone stop → fresh Web resume (s) | Web gate: visitor |
|---|---:|---:|---:|---:|---:|
| 1 | 137 / 133 s | 8 | 144 | 154 → 153.711 | 404 |
| 2 | 135 / 129 s | 23 | 146 | 156 → 155.513 | 404 |

Both invocations exited 0. In each, the stock player displayed red, held its position while paused, sought on its timeline, decoded blue during playback and advanced before stopping. The new browser session resumed within half a second of the phone's displayed stop time and decoded advancing blue frames (`[0,0,253]`). Earlier phone boot, login and control failures did not count. Nor did a developmental run that waited for the color transition instead of exercising the seek control.

Client: upstream `org.jellyfin.mobile` 2.7.3 libre (2070399), APK SHA-256 `f9f4b3ab46cc9434df811194c2d4351417f4db83a4c1a0facd0a662d69533f7f`, signer SHA-256 `d881796ed2a67ff6ef9f676828723c6b1fa18e09388962cba4abc4a594a69131`. No separate anonymous media test, physical handset, cold recovery or production deployment is claimed.

## Original image: catalog scope versus delivery

On the original image (`71545681f8c9ad87a800f084a8481a361e37ec9996af36c11fbc12244e3b71be`, VM ready 137 s), the excluded visitor got an unexpected HTTP 200. No response body was inspected; that status alone did not establish a disclosure.

`run.py IMAGE SCRATCH --inspect-catalog` is a **diagnostic, not the playback journey**. It commissions the same disposable fixture, confirms the server version, and uses separate sign-ins to read each user's **own** identity, effective policy, library views and Recently Added list. The member is the positive control: the check won't interpret two empty catalogs as isolation. It never passes the member's item ID to the visitor or requests playback or media bytes.

Two fresh sites (VM ready **136 / 138 s**) gave the same result on server **12.4.0**:

| Authenticated non-admin | All libraries | Granted libraries | Visible libraries | Recently Added |
|---|---|---:|---:|---|
| `viewer` | Off | 1 | 1 (`Screening`) | 1 (`Field Clock`, Video) |
| `visitor` | Off | 0 | 0 | 0 |

The server returned distinct user IDs; both users had playback and downloading enabled. This is deliberate: the boundary under test is **which library** someone may use, not whether they may play anything. Jellyfin [documents those controls separately](https://jellyfin.org/docs/general/server/users/adding-managing-users/). The existing native diagnostic disables playback globally for its outsider, so its denial cannot settle this question.

The QCOW2 digest above was rechecked. The bundled Jellyfin OCI manifest matches the inventory pin (`sha256:7da5184caa38c553f219f6772476540081f392a68049e2b68c923f6daf877f8e`); its config digest matches `images.tsv`. The generated Caddy route strips identity headers and proxies to Jellyfin; it has no rewrite, response cache or synthetic 200 handler. The original browser fetch disallowed redirects and caching. Its log retained the **200 status**, not a response type, byte count, media signature or server authorization decision; the original site was disposed. Catalog filtering is established on this fixture, but neither disclosure of clip bytes nor a particular server defect is established.

**Disposition:** do not admit the original image for private libraries shared by mutually untrusted users. The derived image was tested on a new site, not installed on existing appliances. Independent review and release provenance remain separate from scoped qualification; catalog-only diagnostics do not count as playback.

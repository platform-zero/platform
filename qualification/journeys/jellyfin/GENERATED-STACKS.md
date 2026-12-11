# Jellyfin: generated stacks

## Direct

[Selection](stack-direct.json): only Jellyfin and Caddy, using the pinned [library-scoped server candidate](../../../graph/components/jellyfin/oci/README.md). Debian image SHA-256 `6c3782f82f70e46ecd4ee7de5dc8cc960b6d411b5162dd19403c315250810b9c`. Each fixture checked the generated native route and the absence of Keycloak and gateway units before running the journey. The stock clients used verified TLS on `jellyfin.p0.home.arpa`; the Android device trusted the public site CA through Settings.

| Receipt | Ready: Web / phone | Web stop → fresh Web resume (s) | Phone stop → fresh Web resume (s) | Visitor Web refusal (Web / phone site) | Exit |
|---|---:|---:|---:|---:|---:|
| `site1.log` | 47 / 47 s | 152.642 → 152.541 | 153 → 152.851 | 404 / 404 | 0 |
| `site2.log` | 41 / 45 s | 152.632 → 152.537 | 155 → 155.441 | 404 / 404 | 0 |

Each invocation used two new Debian sites. The ordinary member played the synthetic clip from red into advancing blue frames, sought, stopped, and resumed blue in a separate Web session. On the paired site only the fresh stock Android player acted before independent Web resume. The library visitor had playback enabled but no library membership and was refused delivery on Web, including for the exact clip ID read on each phone site (`2be89033c9f85775a58d6aa0898ffb98`, deterministic on these identical library paths). No Android denial is claimed. The owner only set up the library and permissions. Both invocations removed their writable disks and client profiles.

APK: Jellyfin Android 2.7.3 libre `org.jellyfin.mobile` (2070399), SHA-256 `f9f4b3ab46cc9434df811194c2d4351417f4db83a4c1a0facd0a662d69533f7f`, signer `d881796ed2a67ff6ef9f676828723c6b1fa18e09388962cba4abc4a594a69131`. Receipts: `/mnt/media/p0-qualification-scratch/jellyfin-auth.wTcwkt8U/direct-runs.UBQ5FPy7/`. The initial `direct.yCqVXRbA` selection failed the schema-2 capability check before building; it has no journey evidence. Final bundle bindings and `GuestAuthGraphTest` passed.

To reproduce, set `ANDROID_HOME` and run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/jellyfin/run.py --direct IMAGE PRIVATE_SSD_SCRATCH --apk PINNED_APK` twice. The unflagged runner and its historical receipts remain separate.

## SSO Web

The [SSO selection](stack-sso.json) uses the scoped Quick Connect adapter with Jellyfin 12.4.0. Debian SHA-256 `cfe1c1c2eed35ddad28a4e8a18d183caeb6489701035e548fc8c977e3c136ba1`. The separate OIDC `jellyfin-quick-connect` client uses verified TLS, S256 and the fixed callback. Only the commissioned owner initializes the roster. Each ordinary member signs in through the shipped Quick Connect UI and receives a Jellyfin session from the server, without a native password.

| Receipt | Ready | Web stop → independent Web resume (s) | Exact clip visitor | Unbound issuer callback | Native password route |
|---|---:|---:|---:|---:|---:|
| `returning-phone.wVQHQ5Kk/site.log` | 85 s | 152.642 → 152.531 | 404 | 403 | 403 |
| `returning-phone.S0Vn2Foo/site.log` | 95 s | 152.643 → 152.533 | 404 | 403 | 403 |

Both Web subruns completed with independent readback of the exact blue clip, matching native identity on warm issuer return, no second password, and separate issuer and native sign-outs followed by an issuer prompt. The independent stock Android subruns are separate and do not borrow the Web evidence.

## SSO stock Android

With the same image and APK pins as above, the stock app generated its own **Use Quick Connect** challenge. The isolated confirmation browser authenticated the resident at the issuer and approved only that pending request. Jellyfin delivered its own session to the app. No app password or browser session was handed to the phone. The phone alone played, paused, sought and stopped; a fresh Web session then resumed advancing blue frames. The exact clip visitor refusal was on Web, not Android.

| Receipt (`phone-quick-connect.3qxWG7qu`) | Ready | Pause / seek (s) | Phone stop → fresh Web resume (s) | Visitor | Exit |
|---|---:|---:|---:|---:|---:|
| `site1.log` | 97 s | 18 / 144 | 154 → 153.624 | 404 | 0 |
| `site2.log` | 93 s | 8 / 146 | 165 → 164.841 | 404 | 0 |

Both phone sites and both Web sites were commissioned independently and their writable disks and profiles removed. Exclude the phone subruns from `returning-phone.wVQHQ5Kk`, `returning-phone.S0Vn2Foo` and `phone-navigation.nJm60teu`: the earlier driver did not select the stock **Use Quick Connect** control. The Web subruns in the first two completed before those separate phone sites booted. Reproduce with `run.py --sso IMAGE PRIVATE_SSD_SCRATCH --apk PINNED_APK`. This qualifies only the scoped playback route and pinned clients, not release or recovery.

## SSO design review

The [community plugin v4.0.0.4](https://github.com/9p4/jellyfin-plugin-sso/tree/83deeb253c668d668ee3cc9b7defc9c5da042424) is a candidate, not an enabled route. The published ZIP (`c09f16ba31059a434ddd7f811e4f9608d4b4c4514cc80a5bf1ca33bee61e1107`) declares ABI `10.11.0.0`, whereas the selected server is 12.4.0. A no-NuGet source compile against the selected server assemblies succeeded (`plugin-abi.AgDzuzlH`), but that did not load the plugin in Jellyfin. The bundled OIDC client left the explicit identity-token validator unset in an offline probe (`oidc-defaults.y7cSfe9z`); HTTPS discovery and issuer-name verification were enabled. That probe does not establish ID-token signature verification. The plugin defaults to `preferred_username` and can fall back to lookup by that name. Use a fixed issuer, explicit token validation and subject-bound mapping with no mutable-account fallback before enabling a route. A separate [Quick Connect adapter prototype](../../../graph/components/jellyfin/oci/sso/README.md) avoids the community plugin's account linking and browser storage initialization. It validates the issuer assertion and resolves only a prebound Jellyfin ID before authorizing a stock client's pending challenge. Jellyfin still issues its native session; the harness will not move tokens or cookies between clients. Two offline builds produced byte-identical plugin files; an isolated 12.4.0 runtime loaded the final build, served the sign-in form, and rejected a confirmation with no bound flow. These are build and runtime checks only. The scored Web receipts above are for the generated image and separate from those prototype checks. Earlier image, bootstrap, TLS, browser storage and logout pilots are excluded.

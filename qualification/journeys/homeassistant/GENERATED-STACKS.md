# Home Assistant: generated stacks

## Direct

[Selection](stack-direct.json), Debian image SHA-256 `225dd57c540a712929ffe05389282dc5a36442c8f6c9f78e8a63f0be1639bbc0`. Caddy served only `home-native.p0.home.arpa`; no Keycloak or gateway was installed. Each fresh HA site was onboarded with a separate setup owner and ordinary resident. Setup successfully listed the resident through `config/auth/list`; after the action the resident tried the same read-only command and got the WebSocket error `unauthorized`. This is an authorization denial, not an HTTP status or a hidden menu.

| Receipt | Web recorder time (UTC) | Companion → Web recorder time (UTC) | VM ready (Web / phone) | Exit |
|---|---|---|---|---:|
| `phone.oJksW1Sy` | `2026-12-10T19:16:37.181Z` | `2026-12-10T19:19:03.651Z` | 35 / 39 s | 0 |
| `phone.NomK9o6C` | `2026-12-10T19:19:55.255Z` | `2026-12-10T19:21:53.809Z` | 41 / 41 s | 0 |

Each invocation used two distinct disposable Debian sites. The Web resident tapped `input_boolean.hall_switch`; a new History page read the `off` → `on` transition of `input_boolean.porch_lamp` from the recorder. On the second site, only the freshly installed Companion tapped the hall switch. The resumed app showed the lamp on and the independent resident browser matched the recorder timestamp. The `config/auth/list` negative was on Web in both cases, not in Android. No physical device was actuated.

Companion 2026.10.1 minimal (`io.homeassistant.companion.android.minimal`, 24906), APK SHA-256 `0e8b7adc7430d3ff414b711d5ad25881c94df442fbce5952b70e580c7f208783`, signer `11194ba809b42ddf0e1a7dec6842a59c7ff1119c5482e95febffd5c6014daa5a`. Both client paths used verified TLS; the fresh AVD trusted the public site CA installed through Settings. Native passwords, not browser sessions, were handed to the phone. Device and browser profiles and writable VM disks were torn down.

Receipts: `site.log` and `site.exit` under `/mnt/media/p0-qualification-scratch/ha-auth.zeSq3dPd/`. Exclude `direct-pair.63pW855a` (fixture rejected Caddy's pinned `172.30.250.6` address) and `direct-pair.Z8Sgl72b` (no emulator boot completion). Neither was used to fill a passing pair. To reproduce, set `ANDROID_HOME`, then run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/homeassistant/run.py --direct IMAGE PRIVATE_SSD_SCRATCH --apk PINNED_APK` twice.

Application SSO, push, recovery and full-release approval are not established by these direct runs.

## SSO

In the integrated `human14` diagnostic the old `phone-trigger` stage covered the action and both foreground checks. It cannot tell whether the switch changed. The current Companion procedure selects the intended dashboard, requires two settled observations of both switches off, taps Hall once and verifies both switches on before and after resuming. If the tap receipt or transition is uncertain, the already signed-in browser can check History without touching either switch. `phone-recorded` means History confirmed the transition **but the phone journey failed**. Never tap again to diagnose a missing receipt. A fresh `human16` site passed this procedure; checkpoint 11 showed both switches on. That does not resolve the action on the earlier site.

[Selection](stack-sso.json). Home Assistant Core 2026.10.4 has no native Keycloak relying party. This candidate uses [hass-oidc-auth v1.4.0](https://github.com/christiaangoossens/hass-oidc-auth/releases/tag/v1.4.0), commit `fd43c1e11751d97e05fa6d78dbecef78fd3f4ff2` (MIT). Compared with owning a provider and the desktop/Companion continuation protocol, reusing the pinned integration keeps OIDC checks, Core login-flow integration, and Companion device confirmation in one maintained implementation. The trade-off is an explicit Core/frontend/provider compatibility review at each pin change; this is not stock Core OIDC. [The image derivation](../../../graph/components/homeassistant/oci/derive-oidc.py) appends the verified integration and license to the stock Core image, not a replacement Core or package download at boot.

A confidential `homeassistant-web` client uses S256 and the exact `https://home.p0.home.arpa/auth/oidc/callback` redirect. The provider verifies issuer TLS and RS256 ID tokens, and is configured for existing users only, with no automatic username/email linking, issuer-group role assignment, or native password provider. [The owned initializer](../../../graph/resources/fragments/v3/homeassistant/r1/oidc-init.py) uses Core auth APIs to create one owner and a separate ordinary resident on an empty volume; it binds `(issuer, sub)` before login and creates no sessions. Ingress strips caller-supplied identity headers and blocks rebuilding the owner through the onboarding user endpoint. Operator-only fixture setup leaves the site location unchanged and analytics disabled; it finishes onboarding in the shipped wizard before the resident action.

The [documented mobile flow](https://github.com/christiaangoossens/hass-oidc-auth/blob/v1.4.0/docs/faq.md#why-does-this-integration-only-allow-for-sign-in-on-mobile-with-a-device-code) is necessary for this Companion pin: the app presents a short device challenge, a clean browser signs in at the issuer and confirms the matching Android device in the provider's UI, and the app obtains its own Core session. The harness transfers no browser cookies, tokens or authorization codes to the phone. A different browser context reads History. This is not in-app Keycloak login or the historical gateway-plus-password route. No code or callback parameters appear in the receipt.

Qualified Debian image SHA-256 `f3f88083d09ac818e648edf3e6a8f0c03a701c0e3fd06556537170212a344428`. Derived app archive SHA-256 `4f80721c2bb177932895eca297916e33c7e0998e82be2c2f76f0b9a4adf51d4f`. The Companion APK and signer pins are the same as in Direct; the app and confirmation browser verify site TLS. The AVD installs only the fixture's public edge and issuer CAs in addition to stock roots.

| Receipt | Web recorder time (UTC) | Companion → Web recorder time (UTC) | VM ready (Web / phone) | Exit |
|---|---|---|---|---:|
| `paired-sso.39HWaIj7` | `2026-12-10T21:07:35.341Z` | `2026-12-10T21:13:03.622Z` | 193.1 / 144 s | 0 |
| `paired-sso.RvKXhsjW` | `2026-12-10T21:12:51.748Z` | `2026-12-10T21:17:06.278Z` | 174 / 120 s | 0 |

On Web, the commissioned non-admin resident actuated the hall switch; a separate History page matched the porch lamp recorder transition. The owner could list users; the resident got WebSocket `unauthorized`. A warm issuer and cold HA tab returned to the same site-local resident ID without a second password submission. The independently verified, unbound issuer actor got 403 at the OIDC callback and 401 from the unauthenticated app API. Issuer sign-out left the HA session usable; stock HA logout then forced an issuer re-challenge. This does not imply bulk token revocation.

On each separate Companion site, a fresh stock app initiated device confirmation, obtained its own HA session, and alone tapped the hall switch. A different resident browser session matched the recorder timestamp and received the Web user-list denial. No Android denial, physical device, push, recovery, or full-release qualification is inferred. Both invocations disposed of their AVDs, browser profiles, and writable disks. The `phone-sso.lvIewsjd` phone-only shakedown also exited 0 but is not needed for the pair.

Use the same command as Direct with `--sso` instead of `--direct`. Bundle bindings, the offline `Guest*Test` suite, commissioning/render regressions, and driver syntax checks passed.

Earlier attempts are excluded: `provider-pilot.L9eD8kPZ` lacked the subject file in the Debian payload; `roster-pilot.IVIwIJkN` failed the mail allowlist; `mail-pilot.9McCP4vy` only commissioned and reached the login form; `web-sso.G1uMM1mq`, `screen-pilot.Imd7jVL6`, and `wizard.Eu2nRVMm` failed owner onboarding; `wizard-finish.bgMmJJxi` and `web-controls.WAdXCJAq` did not finish the session controls. `paired-sso.SVWnxhPU` on the new image reached the admitted and excluded callbacks and did not complete the app logout confirmation; no phone journey ran.

# Home Assistant: resident switch and recorder history

See [generated stacks](GENERATED-STACKS.md) for the `--direct` issuer-free and `--sso` application OIDC receipts. With `--apk`, both modes use separate fresh Debian sites for Web and stock Companion. The unflagged runner below uses the historical gateway profile.

Run `python3 -B qualification/journeys/homeassistant/run.py IMAGE SCRATCH` for Web. Set `ANDROID_HOME` to the SDK and append `--apk /path/to/app-minimal-release.apk` for Web followed by a second fresh site and a fresh API 34 AOSP x86_64 AVD. These scoped commands do not run installed CA. See [Services CA](../../../docs/continuous-assurance.md) for approved phone media; the older results are not AOSP evidence. Build `IMAGE` from `release/p0-qual-homeassistant.json`; use a private scratch directory. See [the VM guide](../../../image/README.md) and [the shared VM fixture](../seafile/vm.py).

The operator commissions the site's private mail and signs in at the issuer for browser ingress. Separately, setup on the private HA native origin creates the original HA owner, one regular resident, two initially off helpers, a dashboard and an off→on automation. No test device, rule or password is shipped in the VM. Setup is not scored. The browser authenticates to HA as the non-owner, non-admin resident. It clicks **Hall switch**, never **Porch lamp**. A new browser page opens HA's History panel, which requests recorder data for the lamp. Its own historical (not live) response must contain off followed by on at the observed transition time.

The paired leg starts both helpers off again. Companion performs its own sign-in on `home-native.p0.home.arpa` using the original resident login; it receives no browser tokens. Through the stock dashboard it taps the hall switch, returns from the background and reads back the checked lamp. The browser, which did not touch either control, independently verifies the same lamp transition in History. The isolated device network can reach only the site's TLS ingress, with the public edge CA imported through Settings.

## Observations

Two consecutive complete Web→Companion invocations exited 0 (four fresh VM sites, two fresh AVDs). Timestamps below are the lamp recorder times, UTC.

| Invocation | Web VM ready | Web off→on | Paired VM ready | Companion→Web history off→on |
|---|---:|---|---:|---|
| 1 | 179 s | 2026-12-04 16:08:58.500 | 171 s | 2026-12-04 16:13:08.427 |
| 2 | 161 s | 2026-12-04 16:16:06.461 | 165 s | 2026-12-04 16:20:14.261 |

Rebuilt QCOW2 SHA-256 `acb183717ef1906e358de43a790d5fe58f5aff86038c86f535958511072794d4`. [Upstream Companion 2026.10.1](https://github.com/home-assistant/android/releases/tag/2026.10.1) `app-minimal-release.apk`, `io.homeassistant.companion.android.minimal` (24906), SHA-256 `0e8b7adc7430d3ff414b711d5ad25881c94df442fbce5952b70e580c7f208783`, signer SHA-256 `11194ba809b42ddf0e1a7dec6842a59c7ff1119c5482e95febffd5c6014daa5a`.

The original image returned 400 on the native manifest; HA reported that its HTTP integration was not set up for reverse proxies. The new guest trusts just Caddy's assigned address on the internal two-service `home-web` network. It also supplies an empty editable automation file and enables software helpers and the mobile app integration. Earlier attempts that reached the dashboard without recorder readback, or stopped during Companion login or at its notification choice, did not pass. The driver now follows login focus after the keyboard moves the fields and declines notifications. No TLS exception, location grant, physical device, cloud push, restore, user-administration denial or whole-release qualification is claimed.

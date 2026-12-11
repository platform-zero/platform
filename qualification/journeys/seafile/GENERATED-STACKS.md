# Generated Seafile private libraries

Both selections include the commissioned ONLYOFFICE companion because the pinned Files fragment also renders its verified private Office CA bundle. The exact Files library, share and file-permission case is scored separately from ONLYOFFICE co-editing. The generated direct client can use `files.p0.home.arpa` for native login and file tickets; the historical `files-native` result is retained separately.

## Direct Web

[Selection](stack-direct.json), Debian SHA-256 `cdd99d6f924b41425b40a39d75f1cf42e2f0b7c51201196498cd06f101e3403b`. `SEAFILENATIVE1` creates rotated disposable native accounts, no mail, issuer or gateway. A normal writer creates a private library and uploads a file; a read-only member independently downloads the exact bytes. A pending write after downgrade, an unrelated member's exact file download, and an uncached download after revocation each return 403. The original digest and absent denied folder are verified again.

| Fresh site (`direct-pair.9Q1wd8kg`) | Ready | Independent download SHA-256 | Read-only / outsider / revoked | Exit |
|---|---:|---|---|---:|
| 1 | 89 s | `28c8a5550f3d1a8e42c13d85e5e0e5787362135f33d490c779ade6f5a682e64d` | 403/403/403 | 0 |
| 2 | 99 s | `3e4d8cc75a5a3f7590ad4465e5ea1e5d4c9badbc13e2ec34590aa207b959f083` | 403/403/403 | 0 |

Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/seafile/run.py direct IMAGE PRIVATE_SSD_SCRATCH`.

## Direct stock Android

Official SeaDroid 4.0.14 (440), APK `fe3964b19ea4b5539bb82af04f3d763a971c5c6f1f3eeb676d11aecb9999d63c`, signer `6e89bba340fc15a65e63ed5e03d9f1dc8b0c8bf46b4ee38495964d1012642d28`. Fresh sites and AVDs on the direct image. Native username/password and TLS at `files.p0.home.arpa`; Chromium independently read the phone's upload. An unrelated account saw neither library; a read-only member had no upload control and an uncached download after revocation returned 403. No Android certificate exception.

| Site | Ready / paired | Web → Android SHA-256 | Android → Web SHA-256 | Exit |
|---|---:|---|---|---:|
| `phone1` | 97 / 272.4 s | `c44c5da7ebc7f0cdb5bf27ed7b36a12ec858f88da69654c6f44bf9d8e081a78f` | `5371824b20a01b9c78234e849c2f0256f864071ccfd3d7312cce8fd594f9773b` | 0 |
| `phone2` | 182 / 206.3 s | `f96a632b6f170e1c90a581022e4b5b085ebf2460ee1de2858ba4905a2775e202` | `6967cd16f4286e829b88e930b506a8578c0349d64f5b33403cf7ee857013ce4e` | 0 |

Use `android_vm.py --direct IMAGE PRIVATE_SSD_SCRATCH APK` with the [stock-client prerequisites](ANDROID.md#run).

## SSO Web

[Selection](stack-sso.json), Debian SHA-256 `235eee3132f7dd5819a711c9b8114bde697ec9a721e49d53d6a672ba6062807e`. Seahub 13.0.28's custom OAuth hook handles the fixed `seafile-web` callback, private TLS, PKCE S256, nonce and signed RS256 token verification. It uses only commissioned `(issuer, subject)` bindings to existing Files users, not issuer email or account creation. Native password POST returns 403. Warm issuer return reproduced the same private file with a new app session and zero password POSTs; issuer sign-out alone left the app session usable, and separate app logout re-challenged at Keycloak. Both sites repeated all three file-specific 403s and independent byte readback.

| Fresh site (`client-sso.u806ZreF`) | Ready | Independent download SHA-256 | Exit |
|---|---:|---|---:|
| 1 | 398.5 s | `f30fb845721bc16cf92f86619c906586c51e5ed9d63f55e10755f7659f696382` | 0 |
| 2 | 247.1 s | `6151a0b59af3d3473307a3abbb4cb891aeb4f6e6cbc9b43e36ecc353da141498` | 0 |

Run the browser command with `sso` instead of `direct`. The stock SSO handoff is a separate test, not inferred from Web. The failed sole-Files compilations omitted the pinned Office CA provider and are excluded. All scored disposable guests and AVDs shut down and their writable state was removed.

## SSO stock Android

The same official APK opened Seahub's stock `client-sso-via-local-browser` flow in Android Chrome. The custom hook resumed only the bound native completion path after S256; the user confirmed the shipped Seahub form and returned to SeaDroid, which owned the polling and native API credentials. Neither a native password nor a copied browser cookie/API token was used. The same fixture verified bidirectional file hashes, absent outsider libraries, read-only upload control, and 403 on a different previously uncached phone download after revocation.

| Fresh site (`overview-stock.wWQgzRps`) | Ready / paired | Web → Android SHA-256 | Android → Web SHA-256 | Exit |
|---|---:|---|---|---:|
| 1 | 163 / 246.9 s | `e76cdf545104c2db0cce0cacc7d34c449605624f5f1c8da49a45c2101e545a73` | `272efea3363ba6308d26dd88885bf4f8b981a06800f39575331ac887cabc0598` | 0 |
| 2 | 157 / 249.3 s | `e2b268853fee249f8ee1f98a79f8947504fabd8b11e27dea5279d98810b48ac2` | `d0e143e6d350d6e65a883a33ccfdbd7064f52c4e799ca917b43773256775050e` | 0 |

Use `android_vm.py --sso`. The `stock-sso.P1CRnGrO`, `stock-browser.Q1EYNshv`, `chrome-foreground.IoP5rwbO`, and `resume-stock.6Y7M24Q9` runs were not passes. Returning through Android Overview preserved the original SeaDroid sign-in activity; Back in Chrome or launching a new Splash activity did not. No global token revocation or mobile Office editing claim.

Receipts: `/mnt/media/p0-qualification-scratch/seafile-auth.kA0wQqm4/`.

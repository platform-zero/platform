# Generated Mastodon private mentions

This report is separate from the pinned historical [Mastodon receipts](README.md). Both builds use the same private origin, `https://social.p0.home.arpa`, with verified TLS and closed signup. Neither publishes a federation listener or imports prior users, settings, messages or credentials.

## Direct Web

[Selection](stack-direct.json), Debian SHA-256 `64c064fcbd4107636850812397a95851c28a41186ed814be91693817e45c4271`. Caddy preserves verified backend SNI `social`; neither Keycloak nor its gateway is installed. The commissioned owner is an ordinary member, not a Mastodon administrator. The two separately activated test people are also ordinary native accounts.

| Fresh site (`seasonal-disabled.c9GHXcRC`) | Ready | Exact private status | Attachment | Nonrecipient | Exit |
|---|---:|---|---|---:|---:|
| `direct1` | 187 s | `117766899061615278` | `117766899013571010` | 404 | 0 |
| `direct2` | 184 s | `117766898909563181` | `117766898854965322` | 404 | 0 |

The shipped Web client published a unique private mention with an image and alt text. A separate recipient accepted the message request and reopened the same status and rendered the image; an authenticated unrelated member could not access the exact status. Both writable guests and disposable browser profiles were torn down. Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/mastodon/run.py --direct IMAGE PRIVATE_SSD_SCRATCH`.

The generated bootstrap disables the optional annual report, which is not part of private messaging. The stock serializer otherwise reads an out-of-profile Redis key during the Dec 10–31 campaign and fails authenticated `/home`. The read-only probe confirmed native HomeFeed was healthy; `bridge-reason.Mp6wkJ5Y` then identified a rejected HGET on the optional report path. No Redis permissions were broadened. Exclude early wrong-network (`line 141`), 500 and diagnostic pilots, including the single-process Puma experiment. Both final bundle checks and the scoped graph, commissioning and Redis tests passed. This section does not count as a stock Android pass.

## SSO Web

[Selection](stack-sso.json), Debian SHA-256 `71324edd87f9bb74a39b9da72ecdadaca36cf079d7b4f6ff798e1e968eb95b1f`. `SOCIALSSO1` commissions three ordinary native users with immutable Keycloak subject links and one verified issuer-only subject. The stock Rails/Devise flow uses the pinned OmniAuth OpenID Connect library, exact `mastodon-web` callback, verified issuer TLS, RS256, issuer/audience/nonce and S256. An unbound subject cannot trigger signup or email reattachment. Native password POST is refused; Mastodon continues to own its app session and private status access.

| Fresh site (`logout-denial.Yjo8YPgW`) | Ready | Exact status | Attachment | Returning native account | Nonrecipient | Exit |
|---|---:|---|---|---|---:|---:|
| `site1` | 199.1 s | `117767023114765512` | `117767023061384972` | `117767021409666207` | 404 | 0 |
| `site2` | 178 s | `117767040841456849` | `117767040747550859` | `117767038742908331` | 404 | 0 |

Both repeated the private mention with image and alt text, distinct recipient acceptance and unrelated-member denial. The clean warm context came from the Keycloak console's password/OTP return, matched the prebound issuer subject and native ID, and reopened the exact status without a second password POST. The independently verified unbound subject got callback 403 and exact unauthenticated status read 401. Native password POST was 403; issuer logout left Mastodon usable, followed by native Mastodon logout, loss of the exact resource and a fresh issuer challenge. Both sites and clients were disposed. Earlier SSO provisioning, view, callback-witness and logout-prompt pilots are excluded. Use the direct Web command with `--sso`. This is not stock Android evidence.

## Stock Android

Official Mastodon 2.13.5 (194), APK SHA-256 `8105d55ed5710b56b8ffb8cabbb7530806656be13ee65e28f4dee14126989b95`, signer `a3f19b26da3fe12b0285685f6ecc41515e6a9adcc5530b47c95d847cdae4a7e8`. Each run used a separate fresh site and AVD. The APK trusts user CAs; the harness enrolled only the disposable serving CA(s) through Settings. The stock app retained its own OAuth consent and session. SSO used a fresh phone issuer sign-in with S256, after independent disposable account enrollment; no Web session was transferred. The phone alone published the private mention, and independent Web clients read the exact status and received a nonrecipient 404. Android attachment and Android denial are not claimed.

| Run (`stock-final.bqLzVY4n`) | Ready | Phone-only status | Web nonrecipient | Exit |
|---|---:|---|---:|---:|
| `direct1` | 122 s | `117767265671233037` | 404 | 0 |
| `direct2` | 108 s | `117767283189862035` | 404 | 0 |
| `sso1` | 165 s | `117767306113062300` | 404 | 0 |
| `sso2` | 147 s | `117767328232988665` | 404 | 0 |

The earlier emulator, server chooser, OAuth return and composer pilots are excluded. Run `python3 -B qualification/journeys/mastodon/android.py [--sso] IMAGE PRIVATE_SSD_SCRATCH OFFICIAL_APK` with the isolated Android prerequisites. All scored clients and writable guests were removed.

Receipts and pinned images: `/mnt/media/p0-qualification-scratch/social-auth.cnL66et6/`.

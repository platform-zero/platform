# Generated SOGo draft qualification

## Direct Web

[Selection](stack-direct.json), Debian SHA-256 `80fd69e45befd7b1dfada3647d65b3857bcde8b8c23058b9d706a8d6c90652c7`. `SOGO1` commissions two ordinary draft-only mailbox users. SOGo and Stalwart own the credentials, with verified browser TLS and private groupware/IMAPS links. The fresh issuer-free stack has no Keycloak, gateway, send grant or host IMAPS forwarding.

| Fresh site (`direct-network.986lFRMD`) | Ready | Draft | Exact decoded attachment SHA-256 | Other mailbox | Exit |
|---|---:|---|---|---:|---:|
| 1 | 59 s | `Field note e3916e821c13` | `08065592e77465c54ac546afbe1d7034db991253387d725d756ee7f89656880a` | 403 | 0 |
| 2 | 53 s | `Field note b11fa610b179` | `4f4d8e5e46a7e288e7ed3c1f12a1440fa4bff6de30b1c81c12361fec2185bd51` | 403 | 0 |

In both guests an ordinary writer saved an unsent draft in the shipped Web UI. A fresh native session reopened and downloaded the message; independent MIME parsing matched the subject, recipient, body, filename and exact 149-byte attachment. The other authorized mailbox could not read the exact draft. Guests, browser state and credentials were removed. Early missing-roster and issuer-network-forwarding runs are excluded.

Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/sogo/run.py IMAGE PRIVATE_SSD_SCRATCH`. Receipts: `/mnt/media/p0-qualification-scratch/sogo-auth.fqF37LCc/`. This does not qualify delivery, calendar/DAV or recovery.

## SSO Web

[Selection](stack-sso.json), Debian SHA-256 `22a1fa6a515645bced1b913ffdcb09a42c83157d67c0ee890c67d2d938fde130`. The owned `sogo-web` callback verifies issuer TLS, S256, RS256, state, nonce and the commissioned subject. Only two bound draft users can request a native SOGo session via the private verified-TLS `groupware` hop. Each callback gets new SOGo and CSRF cookies from the stock login action; there is no reusable session pool or user-entered native password. Native public login and an unbound issuer actor both received 403. The draft profile grants no delivery.

| Fresh site (`sso-new-tab.515l51vD`) | Ready | Draft | Exact decoded attachment SHA-256 | Other mailbox | Exit |
|---|---:|---|---|---:|---:|
| 1 | 71 s | `Field note cfb4b900d3f5` | `4fc0ffa5596ba199baffe499f0c419f6896d9ba4a280c1b4171249946aa3377a` | 403 | 0 |
| 2 | 75 s | `Field note bf35f1ce0dfa` | `f5bc923dc06f4b0bccd644def06b2f9be522a4b6ea1f4de392d2c30869d92ad1` | 403 | 0 |

Both sites reopened the exact MIME via stock Drafts after a warm issuer return with zero password POSTs. Issuer sign-out alone left the draft accessible; separate SOGo logoff removed that session and a new tab challenged the issuer. Earlier incorrect cookie-name assumptions and same-tab navigation races are excluded. Use `run.py --sso`. This does not qualify SOGo's built-in OIDC implementation, delivery, Android or recovery.
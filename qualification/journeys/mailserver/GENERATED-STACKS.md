# Generated private mail delivery

[Direct](stack-direct.json) uses `LOCALMAIL1`, separate native SOGo credentials and no issuer or gateway. [SSO](stack-sso.json) uses the dedicated `SOGOSSO1` local-delivery choice (not the draft choice). The existing `sogo-web` client uses the exact private callback, verified TLS and S256. The pinned bridge validates the issuer-signed token and maps three distinct commissioned subjects to Alice, Bob and the outsider; SOGo issues fresh native sessions without a browser-supplied mailbox password. Verification mail uses separate accounts. The [draft journey](../sogo/GENERATED-STACKS.md) retains its original image pin, roster and no-send privileges.

- Direct QCOW2 SHA-256: `2f16a2ec90222b06f28fb20b360b51820cb260908ac1609d3efc3f6516387584`.
- SSO QCOW2 SHA-256: `229b3480370ecde0d167cded16f8f7d0e0269ad81b7a4adddfb2f2ebea8dddda`.
- Delivery bridge config `6ab22ed38b6bd15a0dc80962ac41a14d71a15c55e00c86fff09aa0cc63fae31d`, manifest `d07d19452ca19f7a5d2517dff634d363ce1968e0a973309d03f2aadc18fdc20a`.

On every fresh site Chromium operated shipped SOGo over verified private TLS. Alice sent a new local message; a new sender context read Sent and a distinct Bob context independently read Inbox. Its Message-ID, subject, body, attachment filename, 2,053-byte MIME payload and independently downloaded ZIP member matched. The separately authenticated outsider received 403 for the exact Inbox item. In SSO an unbound issuer user received 403 without a native session and public native password entry returned 403. The private verified SMTPS control authenticated as Alice, observed local RCPT 250 and external RCPT 550 (relay refused), and issued RSET without DATA. Only SOGo sent the test message. No user-facing SMTP/IMAP route was added.

| Receipt | Ready | Message-ID at `p0.home.arpa` | Attachment SHA-256 | Exit |
|---|---:|---|---|---:|
| <a id="direct-site-1"></a>`pinned.BFSjiIWs/direct1` | 56 s | `ce3e3ee5-510f-0000-5d99-a6e64b4adf13` | `c89d9ee000a9157fe207ae2855ed4a9f736584533db255cafeb3c6b3459fee13` | 0 |
| <a id="direct-site-2"></a>`pinned.BFSjiIWs/direct2` | 56 s | `333d3975-6b54-8909-5817-007141f3cb04` | `530f417623d1a72f02423a237138bfb2ae9347711eb9616c0aca3a486561478f` | 0 |
| `mail-roles.rkFz24Hy/site1` (SSO) | 76 s | `42602fa2-d598-bb0b-72d4-8ffdaa55a4e8` | `9ef8f1c69643bdca633dabc0a047bf3926831e95fa0a5ce4daf67200a9f1b477` | 0 |
| `mail-roles.rkFz24Hy/site2` (SSO) | 84 s | `87b9940c-f46b-bc0c-77ee-c6c463bfde9f` | `83a4c8b6dacfbf9da15c06ba52d0747e4e235bcdf61f9be6aee807b093b2d0ff` | 0 |

Receipts and image bundles are under `/mnt/media/p0-qualification-scratch/mail-auth.HUqaoe57/`; all four writable sites were removed. Exclude the first direct invocation (missing `/usr/sbin`), unpinned bridge compile, and `pinned.BFSjiIWs/sso1` mail initializer refusal (the bootstrap now admits the exact combined delivery and verification roster separately from drafts). Both final image binding checks and the commissioning mismatch refusals passed.

Use `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/mailserver/run.py IMAGE SCRATCH --direct` or `--sso`. No Android, public delivery, recovery or global logout claim. Historical `LOCALMAIL1` evidence is separate.

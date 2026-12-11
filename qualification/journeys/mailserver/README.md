# Mailserver: deliver a private attachment through SOGo

**Passed on two fresh Debian VMs.** Alice sent one unique message from the ordinary SOGo composer. In a fresh Alice session, Sent contained that message. In a separate Bob session, Inbox contained it too. Each person used **Download message**: both MIME copies had the same nonempty Message-ID, From, To, subject, plain-text body, filename and SHA-256 of the decoded attachment. Bob also used **Download all attachments**; the ZIP contained exactly that file with the original bytes. The signed-in outsider opened their own mailbox and got **403** on the exact message-view URL captured when Bob opened it.

For the two new auth modes and their four fresh Debian sites, see [generated stacks](GENERATED-STACKS.md). The historical [scoped selection](../../../release/p0-qual-mailserver.json) plus the fresh `--sogo-local-delivery` policy (`LOCALMAIL1`) are both required. They use the selected SOGo frontend, PostgreSQL directory and Stalwart server, not a mock SMTP receiver. Alice has `emailSend`, Bob has `emailReceive`, and the outsider has neither; all three have separate native mailbox credentials. SOGo uses the original private SMTPS and IMAPS listeners and site CA. Chromium reaches only the private HTTPS frontend. No SMTP or IMAP port is forwarded. The separate `SOGO1` [draft journey](../sogo/README.md) still uses only `groupwriter` and `groupvisitor`, without mail send/receive grants.

**Relay control:** On a separate authenticated SMTPS connection in each guest, Alice's MAIL FROM and Bob's local RCPT TO returned 250. A nonlocal RCPT TO (`external.invalid`) returned 550 with a relay refusal. The control issued RSET and never DATA; only the browser sent the test message. This is local delivery evidence, not public mail, Android, reboot, recovery or full-release qualification.

## Reproduce

Build `release/p0-qual-mailserver.json` with [the VM build interface](../../../image/README.md). Use the [shared Chromium prerequisites](../seafile/README.md), a Debian base with Python 3 `ssl` and `smtplib` for the guest-only envelope control, and a private scratch directory. Run twice, each time with a new blank site and clean browsers:

```sh
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/mailserver/run.py "$image" "$scratch"
```

## Evidence

QCOW2 SHA-256 `a27d025d638d35c8b439e530837957e4d3f60caa8bb8385924df04951d739cd9`; Chromium `153.0.8010.52`, Playwright Core `1.63.0`. Each run sent a different 2,053-byte attachment. The guest-only envelope result was **local 250 / relay 550**, and the SOGo outsider result was **403** in both runs.

| Blank site | VM ready | Message-ID in both downloads | Original and downloaded attachment SHA-256 | Exit |
|---|---:|---|---|---:|
| 1 | 213 s | `<3e343eb0-43ad-7808-44a8-9b5f018f51c7@p0.home.arpa>` | `373683f04f616337930bc904196f7ccd36b5e25c1bb733a09b6852d87c4526e3` | 0 |
| 2 | 196 s | `<bb79f665-c871-4909-6d98-7b2aa6543f4e@p0.home.arpa>` | `19a4d6598d079941e663232becda9b33aa5142ca477c89da54a1d0076f206bea` | 0 |

**Draft-only regression, separate blank site on the same QCOW2:** `SOGO1` reopened the original 149-byte attachment and the other draft user got 403 (VM ready in 137 s). Its four alternate templates were byte-identical to the prior draft bundle. This third site is not counted as a delivery run.

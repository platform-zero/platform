# Mastodon: private mention with an image

**Browser journey passed on two fresh Debian sites**, Mastodon 4.7.4, [selection](../../../release/p0-qual-mastodon.json), QCOW2 SHA-256 `2eba16bb7af52b73a1ab604ccd948d3806b30c0ae11576bbb608830d5df4d485`.

The commissioned poster and two ordinary, confirmed local accounts signed in through the native web UI over verified HTTPS in separate browser contexts. The poster chose Private mention and sent a uniquely tagged post with a generated image and alt text to `labreader` alone. The reader discovered the filtered sender through Mastodon, accepted the request in the UI, and opened the conversation. Its last status, author, visibility and attachment IDs matched the submitted post; the image loaded with its original description. `labvisitor` was authenticated but could not read the same status. No separate media-URL secrecy, federation, stock Android, or release-wide qualification is implied.

| Run | VM ready | Status | Attachment | Recipient accepted request | Nonrecipient status | Exit |
|---|---:|---|---|---|---:|---:|
| recipient1 | 105 s | `117737101782709974` | `117737101724850325` | yes | 404 | 0 |
| recipient2 | 103 s | `117737113567878840` | `117737113515639925` | yes | 404 | 0 |

Earlier attempts are not passes: these exposed an RSS initializer in a selection without the publisher, an upstream HTTP Host mismatch, and unsupported native operations used to prevent duplicate posts, distribute them, and merge filtered notifications. The fixes keep the private TLS identity, scoped Valkey access and native recipient approval. A publishing HTTP 200 was not enough to count a run.

Repeat once per fresh site using `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/mastodon/run.py "$image" "$private_scratch"`. Only the test observer provisions the extra humans. It does not open registration, act as an RSS bot or send public traffic.

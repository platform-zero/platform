# Generated LiveKit call qualification

LiveKit inherits Element sign-in through Matrix Authentication Service. The SFU separately authorizes the actual room call; it has no independent account login. Both profiles use private TLS and the existing isolated, uplink-free RTC tap. No public TURN, WAN traversal or background ringing is measured.

- [Direct](stack-direct.json), Debian SHA-256 `d3a28af01c5e59688a1ab3bfe14df4534d67652c01afbc977d88d33c5787fd0e`: ordinary native MAS accounts; no Keycloak or gateway.
- [SSO](stack-sso.json), Debian SHA-256 `16e3d379d295f7611c216c04e93c363d5262877e8b01ac55fe1159a82c9f24a8`: ordinary issuer users via MAS. Files contain no independent SFU identity credentials.

In the separate integrated `human14` diagnostic, Web failed before its checkpoint with no client stage. Android passed on its own actors. The Web driver now distinguishes sign-in, first-device setup, room actions, lobby, admission, media, denials and call controls by fixed labels only. A slow or detached widget must not cause another lobby click or admission submission. Neither the elapsed time nor the phone result identifies the previous Web failure.

`human16` failed Web at `caller-lobby` and Android at `room-invite`. That phone label extended through the Web peer opening the call. Neither produced a checkpoint. The pinned Element Web 1.12.36 desktop header can open a **menu** with separate Legacy and Element Call options. In isolated Chromium with a synthetic delayed menu the previous one-click fence opened the menu once but never chose a platform. The new driver opens that menu once, checks the selected item belongs to the open video menu, chooses Element Call once, and waits for its widget. The callee can join an existing call only. A mismatched menu must not place a call. The phone now separates accepting the invitation from the peer lobby and admission. This reproduces a driver defect, not the historical on-screen state or a successful media call.

## Web

On each fresh site two room members joined the shipped Element Call UI. Each received the other actor's distinct tone and video color over the selected private UDP path with DTLS connected. Muting stopped remote audio while video continued; unmuting restored it, and hanging up removed the remote video. An authenticated outsider independently received `403 M_FORBIDDEN` for both room membership and SFU admission to that active call. Every site exited 0.

| Receipt | Ready | Alice receives Bob | Bob receives Alice | Room / SFU |
|---|---:|---|---|---|
| <a id="direct-site-1"></a>`direct-web1` | 47 s | blue, 12 frames, 879 Hz | red, 8 frames, 445 Hz | 403 / 403 |
| <a id="direct-site-2"></a>`direct-web2` | 49 s | blue, 10 frames, 879 Hz | red, 9 frames, 445 Hz | 403 / 403 |
| `sso-web1` | 117 s | blue, 10 frames, 879 Hz | red, 7 frames, 445 Hz | 403 / 403 |
| `sso-web2` | 135 s | blue, 12 frames, 879 Hz | red, 8 frames, 445 Hz | 403 / 403 |

## Stock Element X

New runs require [the same signed Element X 26.12.0 as chat](../element/GENERATED-STACKS.md). The following measurements use the earlier client, not evidence for the new pin.

Official Element X 26.10.0 (202610004), APK SHA-256 `c974bf384c98926765746b1324cd43f75c54bc3ba542957132c887698eacf9a6`, signer SHA-256 `6a2fdc3148049ce0d5c6e85010723b83fb207d20c7477f5c22ac53c877e92d47`. The phone uses the stock application and browser sign-in, grants microphone and camera in Android, joins the live call and hangs up. The browser measures the phone's blue video and 879 Hz audio; the phone independently displays red and plays 440 Hz. The browser observes the remote participant leave. ACL negatives are Web scope, not phone-side claims.

| Receipt | Ready / paired | Browser video frames | Phone red / 440 Hz energy / RMS | Exit |
|---|---:|---:|---|---:|
| `port-fix.BKIv4gjQ/site1` (direct) | 49 / 131.1 s | 98 | 0.437 / 1.000 / 0.0334 | 0 |
| `port-fix.BKIv4gjQ/site2` (direct) | 47 / 131.0 s | 76 | 0.437 / 1.000 / 0.0334 | 0 |
| `sso-phone1` | 124 / 174.3 s | 94 | 0.437 / 1.000 / 0.0334 | 0 |
| `sso-phone2` | 125 / 160.2 s | 71 | 0.437 / 1.000 / 0.0334 | 0 |

Receipts: `/mnt/media/p0-qualification-scratch/livekit-auth.h1qcQi6j/`. Use the [private-LAN runner](README.md#reproduce), with `--direct` for direct mode and `--apk` for phone. Historical private calls are reported separately. Excluded `direct-phone1`, `native-phone.TYXx9iyH`, `native-diagnosis` and `native-screen`: the original launcher only enabled unprivileged private DNS/TLS listeners when `--apk` was the first option, so `--direct --apk` did not reach sign-in. The fixed launcher accepts either option order. All eight scored guests and disposable client states were torn down.

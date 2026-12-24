# LiveKit: private Element Call on Web and Android

**The scoped call journey passed twice with two browsers and twice with stock Element X paired with a browser.** The Web runs also measured separate room and active-call admission denials. This is not whole-release qualification. See [generated stacks](GENERATED-STACKS.md) for the separate direct and SSO images and their eight fresh-site receipts.

## Scoped development harness

The recorded Google APIs runs are historical. For Services CA, use [the approved AOSP runtime and restricted client](../../../docs/continuous-assurance.md); the scoped commands below are not a CA execution path.

Build the [LiveKit selection](../../../release/p0-qual-livekit.json) using the [VM guide](../../../image/README.md). Use the [Element prerequisites](../element/README.md) for Chromium, Playwright, APK, API 34 AOSP x86_64 AVD, private mail and KVM. The phone fixture additionally needs OpenSSL and a Python environment with `grpcio` and `grpcio-tools` (both measured at 1.86.0); it generates bindings from the installed emulator SDK's `emulator_controller.proto`. No physical camera or microphone is used.

From the checkout, run the browser case first. `$image` is the scoped read-only root QCOW2 and `$scratch` is an existing private writable directory. Each invocation commissions and disposes of its own writable site; `--apk` starts a fresh AVD and runs the paired journey instead of the two-browser case.

```sh
umask 077
sudo -n unshare -n -- bash qualification/journeys/livekit/private-lan.sh "$image" "$scratch"

export ANDROID_HOME=/path/to/android-sdk
export RTC_DRIVER_PYTHON=/path/to/grpc-venv/bin/python
sudo -n --preserve-env=ANDROID_HOME,RTC_DRIVER_PYTHON unshare -n -- \
  bash qualification/journeys/livekit/private-lan.sh "$image" "$scratch" --apk "$apk"
```

## What was measured

Alice creates a private encrypted Matrix room and invites Bob. On Web both members use the stock Element Call widget, get 200 from the SFU authorizer, select private UDP with connected DTLS, and receive the other sender's distinct color and tone. The measurement matches incoming audio track IDs to RTP and checks decoded video frames increase. When Alice mutes, Bob must observe silence while video continues; after unmute the tone must return. After hang-up, the remote video disappears.

The uninvited visitor is independently signed in. Synapse refuses the room join in the UI. **During the active call**, a separate policy check uses the visitor's own SDK in that visitor's tab to request admission to the same call through `/livekit/jwt/sfu/get`. Both denials must be `403 M_FORBIDDEN`; neither an anonymous 401 nor a room denial alone counts. The visitor's assertion stays in its own browser. The admission check is not a substitute for either member's UI call or media measurements.

| Two-browser run | VM ready | Alice received Bob | Bob received Alice | Visitor: room / SFU | Exit |
|---|---:|---|---|---|---:|
| 1 | 143.0 s | blue, 12 frames, 879 Hz | red, 8 frames, 445 Hz | 403 / 403 | 0 |
| 2 | 149.0 s | blue, 12 frames, 879 Hz | red, 8 frames, 445 Hz | 403 / 403 | 0 |

On Android, Bob signs in with the stock signed Element X app, accepts the invitation, joins Alice's live call and grants microphone and camera access through Android's permission prompts. The test feeds a blue image and an 880 Hz tone at the **emulated camera and microphone**. It measures the browser's actual received tracks and the phone's displayed red pixels and speaker PCM for Alice's 440 Hz tone. The normal in-call volume buttons set the phone playback level; no gain is applied to the captured speaker samples. Bob ends the call on the phone; Alice's browser verifies the remote video is gone.

| Element X ↔ Web run | VM ready / journey | Browser received from phone | Phone received from browser | Exit |
|---|---|---|---|---:|
| 1 | 147.0 / 158.2 s | RGB 0/1/249, 97 frames, 879 Hz | 43.7% red in sampled area, 440 Hz energy fraction 1.000, RMS 0.0334 | 0 |
| 2 | 149.0 / 158.1 s | RGB 0/1/249, 93 frames, 879 Hz | 43.7% red, 440 Hz energy fraction 1.000, RMS 0.0334 | 0 |

The two phone passes used different sites, AVDs and rooms. An intervening fresh run timed out before Element X reached Chats and was not counted. The earlier headless PulseAudio experiment exchanged video but measured silence. The passing fixture instead uses the SDK's microphone injection and speaker stream over a mutually authenticated local emulator control connection, with a disposable CA used only for that connection. It does not change app TLS, read app credentials, or carry call signaling or media between peers.

## Inputs and limits

- QCOW2 SHA-256 `8d74f75cf669faa600e569f618211f9a1ee0898dfa5a763219eb9f76f40cae98` (11 fragments, 13 OCI archives); LiveKit 1.13.11, MatrixRTC authorizer 0.9.0. Chromium 153.0.8010.52; Playwright Core 1.63.0.
- Stock `io.element.android.x` 26.10.0 (202610004), APK SHA-256 `c974bf384c98926765746b1324cd43f75c54bc3ba542957132c887698eacf9a6`, signer SHA-256 `6a2fdc3148049ce0d5c6e85010723b83fb207d20c7477f5c22ac53c877e92d47`. Android 14/API 34 Google APIs x86_64; emulator 37.2.13.
- The fixture attaches a private tap. The guest owns `172.31.251.2/30` and its opted-in UDP 7882 listener; the peer has `.1`. The SFU uses its named `rtcice0` interface rather than an unstable `ethN` index. Neither client joins a container backend network. No public TURN, SDP rewrite, TLS exception or driver-side media tunnel. This does not test WAN traversal, background ringing, or sustained call quality.
- The guest supplies the private Matrix discovery route and actual public edge root for the authorizer. `admission.py` remains a narrower signaling diagnostic: `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/livekit/admission.py "$image" "$scratch"`. A successful grant alone is not a call.

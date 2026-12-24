# Element: a private encrypted conversation on web and Android

Run against the [scoped Element selection](../../../release/p0-qual-element.json). It includes Element Web, Synapse, Matrix Authentication Service (MAS) and the private identity provider. The runner uses the opt-in three-person Element roster. No external homeserver, public account or production site is needed.

## Run

Use the [VM build tools](../../../image/README.md), [browser host prerequisites](../seafile/README.md#run) and, for the phone leg, the [isolated Android emulator prerequisites](../seafile/ANDROID.md). Set `JAVA_HOME` to Java 21, `ANDROID_HOME` to the local SDK, and `apk` to the [upstream Element X 26.12.0](https://github.com/element-hq/element-x-android/releases/tag/v26.12.0) `app-fdroid-x86_64-release-signed.apk`. The reviewed AOSP AVD needs Chromium (`org.chromium.chrome`) for delegated sign-in. For Services CA use the [pinned phone media procedure](../../../docs/continuous-assurance.md); historical Google APIs results below do not cover AOSP. Run as a non-root KVM user, from the repository root:

```sh
umask 077
export PATH="$JAVA_HOME/bin:/usr/sbin:$PATH"
mkdir -m 700 "$work"   # new private scratch directory
image/build-profile.sh image release/p0-qual-element.json "$oci_dir" \
  "$work/release" "$debian_base_tar" "$epoch"
npm ci --prefix qualification --ignore-scripts --no-audit --no-fund
python3 -B qualification/journeys/element/run.py \
  "$work/release/p0-debian13.qcow2" "$work" --apk "$apk"
```

Omit `--apk` for the browser-only journey. With it, the runner checks the APK digest and signer before boot, runs Playwright, disposes that site, then boots a **separate blank site** and a new AVD for Element X. Repeat only the Python command for another independent run. Use the process exit status: a successful message exchange alone does not establish that both legs and their teardown completed.

## Generated stacks (row 3)

See [generated qualification and receipts](GENERATED-STACKS.md) for the two distinct images. Build with [stack-direct.json](stack-direct.json) and use `run.py --direct` for native MAS members without Keycloak, or build with [stack-sso.json](stack-sso.json) and use `run.py --sso`. The generated plan selects Element as an application journey with MAS and Synapse; the build and binding checks alone do not prove sign-in. The SSO browser check starts at Element, warms the issuer separately via the account console in a clean context, and requires the same Matrix user on return through `matrix-mas` without submitting another password. It also checks the enrolled subject's non-admin MAS link. For the generated phone tests, Bob sets up a device verification key using Element’s normal Web settings, then signs in independently on stock Element X; no Matrix session is shared. A nonmember's Web client must be denied that same phone room. The measured runs below are for the older image, not receipts for this selection or for a direct login.

## What a pass proves

- **Playwright:** Alice creates a private room with Megolm encryption enabled and invites Bob. In independent browser sessions they exchange unique messages. The driver checks the sending client's actual `m.room.encrypted` acknowledgement and finds the exact plaintext on the receiving client's timeline at the matching event ID. A third signed-in Matrix user follows the known room link, cannot see either message, and gets a Synapse `403 M_FORBIDDEN` on attempting to join.
- **Element X:** Bob enrolls his identity at the private issuer; that step does not create a Matrix device. On a stock Android app he selects the private homeserver and signs in through the app's real Chrome Custom Tab. The test drives the visible issuer and consent forms; it does not copy a browser Matrix session onto the phone. Android trusts the new site CAs, with no certificate exception. Bob accepts Alice's invitation, reads her new message and swipes that single proposal to open the native Reply composer. The original and its quoted preview must be present before one Send. Alice's browser must render exactly one decrypted reply and match its ID to the sole encrypted phone event in that room. Its `m.in_reply_to` must name Alice's original event. After the denial and peer shutdown, two separate phone observations must each show one reply, not two copies of Bob's message. A quoted proposal is not a second reply. Element X 26.12.0's `TimelineItemTextView` exposes the plain text on a wrapping `Box` as well as its rendered child. The observer counts that description and text once only for a single, enabled, geometrically contained `TextView` descendant with the same body. Siblings, two wrappers with their own text, or matching text in a composer and a bubble remain separate even at identical coordinates. No refresh, restart or resend on failure. Earlier runs below did not check the native reply relation.

## Measured runs

Both full invocations exited **0**; the two legs of each used different sites on the same read-only image. Times below are client journeys, excluding VM commissioning.

| Run | Web VM ready | Web exchange and outsider denial | Phone VM ready | Element X handoff incl. issuer enrollment and browser readback |
|---|---:|---:|---:|---:|
| 1 | 150.0 s | 15.7 s / 403 | 146.0 s | 138.6 s |
| 2 | 142.0 s | 15.6 s / 403 | 142.0 s | 137.1 s |

The two encrypted Android replies read back on web were `$tkisWtQ5Dv3agIRTSBWtTlumEh72tmhk32ItTh5Kfdc` and `$v0c5ErV2tJaDqoGGVMTYDtmcJHk3N7RN_1qD_8-1Ea0`. These identify the measured events, not expected values for future runs.

Measured QCOW2 SHA-256: `53648ed099de5d827793d57f5ff6fe592ead3e5410d9ed258830f45b6d4014ce`. Android: `io.element.android.x` 26.10.0 (202610004), Google APIs Android 14/API 34 x86_64. APK SHA-256 `c974bf384c98926765746b1324cd43f75c54bc3ba542957132c887698eacf9a6`; signer SHA-256 `6a2fdc3148049ce0d5c6e85010723b83fb207d20c7477f5c22ac53c877e92d47`.

This is evidence for **new messages in an invite-only encrypted room**. It does not test recovery of old keys, cross-device verification, federation, calls or push delivery, and does not qualify the whole release.

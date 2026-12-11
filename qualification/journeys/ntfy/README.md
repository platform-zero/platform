# ntfy: private alerts in Chromium and stock Android

**Historical only: ntfy is not selected on new Debian images.** The [archived eight-fragment stack](legacy-selection.json) ships a **Private notifications → Read cached messages** page and a separate native route. These journeys test two different behaviors: reading a retained alert and receiving a *new* alert while the phone app is in the background. Neither is a release gate.

## Run both, in order

Use a non-root Linux KVM host with the [VM build tools](../../../image/README.md), the [Chromium prerequisites](../seafile/README.md#run) and the [isolated Android emulator prerequisites](../seafile/ANDROID.md). The Debian base must include Python 3 with SQLite for NTFY1 commissioning. Supply the [upstream F-Droid flavor APK](https://github.com/binwiederhier/ntfy-android/releases/tag/v1.25.2); `run.py` checks the release digest and signing certificate before boot.

```sh
# From the repository root. work is a new private directory; JAVA_HOME points to Java 21.
umask 077
export PATH="$JAVA_HOME/bin:/usr/sbin:$PATH"
mkdir -m 700 "$work"
image/build-profile.sh image qualification/journeys/ntfy/legacy-selection.json "$oci_dir" \
    "$work/release" "$debian_base_tar" "$epoch"
npm ci --prefix qualification/journeys/seafile --ignore-scripts --no-audit --no-fund
export ANDROID_HOME=/path/to/android-sdk
python3 -B qualification/journeys/ntfy/run.py "$work/release/p0-debian13.qcow2" "$work" --apk "$apk"
```

Repeat the last command on the same read-only image for a fresh VM site and AVD. Omit `--apk` for the standalone browser journey. The runner shares the Seafile pilot's VM transport, private mailbox, Chromium login and device helpers, not its user accounts or assertions. Credentials and private CA trust are scoped to the disposable fixture.

## Evidence required

- **Browser:** A write-only publisher sends a unique alert to `webservices-alerts`. The subscriber signs in with the real issuer and submits their personal token on the shipped page. Chromium must render the acknowledged event ID, title, topic and body. A separately signed-in visitor gets 403 and no alert; the same original visitor token must also yield ntfy's native `40301` (`forbidden`) on the native topic. An anonymous read is refused with 401, independently of the valid visitor's topic denial.
- **Android:** The stock app trusts the new site's CA and uses its own per-server `Authorization` setting with the subscriber token. It subscribes on `ntfy-native.p0.home.arpa` using WebSockets in a network namespace with no public uplink. The driver waits for the stock app's private stream to open, leaves the topic, and verifies the launcher is foreground **before** publishing a different alert. The pass requires an active Android notification from `io.heckel.ntfy` with that title and body, a tap in the system shade that opens the matching topic and message, and readback of the same event ID in a fresh browser context. Stream readiness, a service icon, or history appearing only after reopening does not count as delivery. This is not a Doze or long-duration reconnect test.

## Measured paired runs

Both invocations exited **0** on fresh disposable VM sites and AVDs. Browser statuses were **200 subscriber / 403 visitor / 401 anonymous** in both. The Android event ID below is also the ID independently read back from history.

| Run | VM ready | Playwright | Web event ID | Android event ID | Publish acknowledgement to notification tap and readback in app | Android journey incl. fresh browser |
|---|---:|---:|---|---|---:|---:|
| 1 | 138.0 s | 4.9 s | `KeKYpGLAUzSV` | `1uJFNuyMaavI` | 10.4 s | 111.1 s |
| 2 | 136.0 s | 4.9 s | `qLQe7XT39p9N` | `lxrHrn1kPscG` | 10.4 s | 111.2 s |

Measured inputs, not release pins: QCOW2 `761b71fc12a32ca1e3ee44c732780e93ad8bccde9a607a4b45dfc8306b64bdbc`; Chromium `153.0.8010.52`, Playwright Core `1.63.0`; `io.heckel.ntfy` 1.25.2 (63), APK SHA-256 `8a1075c0963caa1e0dc404996531bc641cb2b982f92a4bc692d4999f9eb53f39`, signer SHA-256 `6e145d7ae685eff75468e5067e03a6c3645453343e4e181dac8b6b17ff67489d`. The app supports API 26+ and x86_64; these runs used Google APIs Android 14/API 34 x86_64. No Firebase, public relay or TLS exception was used.

Commissioning originally failed before either client could connect. The guest now verifies the realm input with the renderer's exact `1000:0`, `0400` custody and exclusively creates an empty private staging `auth.db` for the native CLI to initialize. The changes are limited to initial install; they do not reissue credentials on recovery. A subsequent Android attempt timed out without an OS alert; the passing runs above use an observed open subscription before publish and do not retry an uncertain publish.

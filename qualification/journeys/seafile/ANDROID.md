# Seafile: Chromium ↔ stock SeaDroid

This opt-in test uses the [scoped Seafile VM](../../../release/p0-qual-seafile.json), three disposable users, real Chromium and the upstream signed Android app. It does not use the native diagnostics runner, a mobile web view, a patched APK or a release-approval receipt.

## Continuous assurance

Use the [Services CA media and execution procedure](../../../docs/continuous-assurance.md) with independently approved AOSP Android 14 x86-64, Chromium, standalone WebView and the stock AOSP pickers. A Google APIs AVD is not an alternative. The scoped commands below describe the separate development harness, not installed CA or release evidence.

## Scoped development harness

Build the scoped QCOW2 from **this checkout** and install the browser dependencies as in the [web suite](README.md#run). The web-only pilot's original QCOW2 does not contain the native transfer-ticket origin correction.

Additional host requirements: Linux with unprivileged user/network namespaces, KVM, `nsenter`, `ip`, `dnsmasq`, Android SDK emulator/platform-tools, build-tools 36.0.0 (`apksigner`) and the reviewed `system-images/android-34/default/x86_64/` runtime. Allow disk space for a disposable AVD. Supply [upstream's `seafile_4.0.14.apk`](https://github.com/haiwen/seadroid/releases/tag/v4.0.14); the test verifies the published release digest and APK signature **before booting**. The APK declares min SDK 28 and ships x86_64 libraries; the chosen API 34 system is one compatible device, not a minimum OS requirement or a version matrix.

```sh
export ANDROID_HOME=/absolute/path/to/android-sdk
export PATH="$JAVA_HOME/bin:/usr/sbin:$PATH"
python3 qualification/journeys/seafile/android_vm.py \
  "$work/release/p0-debian13.qcow2" "$work" /absolute/path/to/seafile_4.0.14.apk
```

Repeat the last command for another blank site and device. Use a non-root KVM user and do not enable protocol/debug logging. Wait for exit 0. The VM fixture, emulator, ADB daemon, temporary accounts, CA database and AVD data are disposable.

## What it checks

- A private emulator network resolves the two Files names to the VM's private edge. The relay copies TCP bytes; it does not terminate TLS, issue certificates, rewrite traffic or impersonate a server. Android Settings installs the new site's public CAs via the stock certificate and document pickers. SeaDroid uses its ordinary HTTPS account login. The driver never accepts a certificate exception.
- The browser writer creates two private libraries and shares them read-only with the reader. The outsider signs in with separate credentials. The browser checks the known file's denial and the owner's unchanged bytes. SeaDroid checks the outsider's library listing and the reader's disabled upload control.
- The Android reader opens the first shared file in SeaDroid. The test hashes the downloaded bytes from the app's external media cache, not a filename or the sender's fixture. Cache creation does not prove the preview appeared: wait for the preview, go back once and confirm the original two files in the same listing.
- The writer re-reads the sole read-only grant, removes it once and observes the matching successful DELETE and an empty share list from a new document. The reader opens a **different, previously uncached** file from the stale listing. Require the original reader process, no prior file response or cached bytes, stable coordinates, one tap, the stock error view, a 403 specific to the original host, library and file, and no downloaded bytes. An unrelated 403, a contradictory success, DNS or TLS failure does not count.
- The Android writer selects different bytes from **Downloads** in the system file picker and uploads to the second library. A fresh browser reader session downloads the file and must reproduce its SHA-256. UI Automator drives the app; no API calls substitute for either transfer.

## Historical measurements (Google APIs, not AOSP evidence)

Two standalone invocations exited **0**, reusing the read-only QCOW2 but no writable state. Times in the paired column include emulator setup, OS trust installation, account enrollment and both transfers, not VM commissioning. The hashes below are the independently checked payloads, not image hashes.

| Run | VM ready | Paired | Browser → Android SHA-256 | Android → browser SHA-256 | Uncached read after revocation |
|---|---:|---:|---|---|---:|
| 1 | 227.1 s | 216.0 s | `282c1616a68d9e90d5a512bd03bf70b90f2cc36d519ce13c992f09f248a5b149` | `2ec29bc7f552f3eb3cddb6f240984071e6a056321502c2c85d49c57ae9578395` | 403 |
| 2 | 259.1 s | 228.1 s | `1e652f65074c3d528eb836f037ab5ca22ae8762ad5f8c1cce03c9e4743c21244` | `918f1d919c367024e8f195189d36c9b00b59edab07fd1e467a3e8ead39da5d15` | 403 |

- Client: `com.seafile.seadroid2` 4.0.14 (440), APK SHA-256 `fe3964b19ea4b5539bb82af04f3d763a971c5c6f1f3eeb676d11aecb9999d63c`; signing certificate SHA-256 `6e89bba340fc15a65e63ed5e03d9f1dc8b0c8bf46b4ee38495964d1012642d28`.
- Device: `google/sdk_gphone64_x86_64/emu64xa:14/UE1A.230829.050/12077443:userdebug/dev-keys`, Google APIs x86_64 revision 14, emulator 37.2.13. `system.img` SHA-256 `156534aa2c707edfb57026f7b573a561e513433d7643d9ce3230ae6d65804c7a`.
- Seafile 13.0.28, scoped Debian QCOW2 SHA-256 `027c52837f697daeda15a214c9a95768c9faacaf9119c9f2658ec66ac7086de3`. The standalone web regression also exited 0 against this image: Chromium 153.0.8010.52, Playwright Core 1.63.0, 30.8 s browser journey, with 403 for the read-only write, outsider download and revoked download.

These results cover one Seafile stack and one Android configuration. They do not qualify the release or test restore.

## Why the VM changed

SeaDroid 4.0.14 [checks a transfer certificate against the account hostname](https://github.com/haiwen/seadroid/blob/v4.0.14/app/src/main/java/com/seafile/seadroid2/ssl/SSLTrustManager.java). Seahub's single configured file-server origin originally returned browser-host tickets even to `files-native.p0.home.arpa` accounts. Listing worked but downloading failed with `SSLHandshakeException`. The guest's Seafile reverse proxy now advertises the existing native `/seafhttp/` route in native GET ticket responses. The backend still issues and verifies the ticket. Browser-host links, CA trust, hostnames, the login gateway, and the grant model are unchanged.

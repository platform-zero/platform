# Offline Android UI smoke (not qualification)

Use a Linux x86-64 host with unprivileged user/network/mount/PID namespaces, `/dev/kvm` accessible to the current non-root user, and a distro JDK under `/usr` (the `java` in the system PATH). Provision the public stock SDK **before** the run: platform-tools, Emulator, Build Tools 36.0.0 and Google APIs x86_64 system images for API 34 and 36. Supply the existing pinned APK cache; this lane does not fetch anything. Keep at least 16 GiB free in the scratch filesystem.

From the product checkout, set the three absolute paths to your existing SDK, pinned APK cache and a fresh owner-only scratch directory **outside the inputs**:

```sh
scratch=$(mktemp -d /path/to/private-parent/android.XXXXXXXX)
chmod 700 "$scratch"
chmod g-s "$scratch"  # In case the parent directory carries setgid.
qualification/scripts/guest-android.sh "$sdk" "$apk_cache" "$scratch" "$PWD/qualification/cases"
python3 -B qualification/scripts/test_guest_android.py
```

The launcher runs APIs 34 then 36, even if API 34 has a blocked client. Each API gets its own ephemeral HOME, AVD, console/ADB state and a loopback-only network. The old root is detached before SDK tools run: only the nonrecursive `/usr` runtime, selected stock JVM/font/CA files, read-only SDK/APK and suite inputs, private scratch, private proc/shm, and the minimum device set including KVM are exposed. The worker cannot add a route or interface. It never invokes the historical emulator or live-journey scripts. The PID namespace owns the foreground ADB daemon/emulator and kills remaining descendants on exit. The outer launcher waits before removing its runtime directories. On `INT`/`TERM` it stops only its active supervisor and children. If the launcher is forcibly killed, its independent deadline bounds the namespace lifetime; do not reuse that runtime directory. No AVD, image, CA, or host configuration is modified outside scratch.

The case map comes from `manifest.json` and `official-clients.json`; the only APK pins come from `android-apps.json`. For HTTPS publisher assets with no GitHub-style filename, only a unique flat-cache asset-name/suffix match with the exact pinned SHA qualifies; no URL is opened. An APK is installed and launched once per API; services sharing it reference the same single observation, not separate executions. SHA and signer/guest-identity checks and exact installed-base-APK readback reuse `qualified-runner.py`; the worker also checks the badged package, stock guest ABI list and unprivileged ADB shell. The launcher activity is resolved for the exact package. A successful dispatch or process alone is insufficient: an allowlisted app view must be visible in the UI hierarchy while the same package is resumed and window-focused, both before and after the UI dump. A system permission prompt is reported as a refusal, not dismissed. No input, permissions, terms, identities, server URLs or app setup are supplied.

Each `lane.json` records isolation, boot/identity, input hashes and outcome counts. Per-case JSON holds only fixed statuses, public package/launcher metadata, hashes, and a fixed view label when observed. Raw tool output, UI trees, screenshots, transient installed paths, device keys and runtime state are not published. Statuses distinguish missing pins/files, pin/package mismatch, ABI incompatibility, install/byte-readback/launch refusals, no foreground and no expected view. ABI compatibility is based on what the stock image advertises, including its native bridge where present, not on forcing an ABI or claiming an arm64 guest. An unsuccessful diagnostic exits nonzero without aborting the remaining apps or second API.

This lane provides **offline first-screen diagnostics only**. It does not exercise a server, authenticate, prove any service action, or count as Android qualification, INSTALL, or RESTORE evidence.

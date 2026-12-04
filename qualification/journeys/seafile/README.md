# Seafile: private file sharing in Chromium

Run this journey against a **disposable** Debian VM built from [`p0-qual-seafile.json`](../../../release/p0-qual-seafile.json). It tests web-to-web sharing; it does not test SeaDroid or approve a release. For the separate stock Android handoffs see [Chromium ↔ SeaDroid](ANDROID.md).

## Run

Use a trusted Linux build/test host with Java 21, the [VM build tools and inputs](../../../image/README.md#build), QEMU/KVM, OVMF, `mke2fs`, Python 3, Node 20+, npm, `/usr/bin/chromium` and NSS `certutil`. Run as a non-root KVM user. Allow 16 GiB guest RAM and room for the read-only image plus a 48 GiB sparse site disk. Use a private working directory; do not point this at a production image, browser profile or site disk.

From the repository root:

```sh
umask 077
export PATH="$JAVA_HOME/bin:/usr/sbin:$PATH"   # JAVA_HOME points to Java 21
mkdir -m 700 "$work"                         # new, on a disk with space
image/build-profile.sh image release/p0-qual-seafile.json "$oci_dir" \
  "$work/release" "$debian_base_tar" "$epoch"
npm ci --prefix qualification/journeys/seafile --ignore-scripts --no-audit --no-fund
python3 qualification/journeys/seafile/vm.py "$work/release/p0-debian13.qcow2" "$work"
```

`oci_dir` holds the selected canonical OCI archives; `debian_base_tar` is the Debian base, not a deployed site. `epoch` is the numeric build timestamp. The driver uses system Chromium, not a downloaded browser. `npm ci --offline` also works with the locked package already in the npm cache. No package download is needed during the VM run.

**Repeat only the last command** to exercise the same root on new data, including after driver changes. Each invocation boots a new site, commissions three accounts via the V4 policy, runs the browser, then shuts down QEMU and removes the site disk, firmware variables, credentials and private trust database. The release image remains available for reruns. The final JSON line reports versions, the payload hash, HTTP statuses and browser seconds; VM commissioning is timed separately. Check the command exit status, not just a progress line.

## Measured VM runs

Two standalone invocations exited **0** on separate blank site disks. Both used the same ten-fragment selection, built once (24 generated services, 11 OCI archives). The firmware variables, site, trust store and browser sessions were new each time.

| Run | VM ready | Browser journey | Downloaded payload SHA-256 | Read-only write / outsider download / revoked download |
|---|---:|---:|---|---|
| 1 | 415.1 s | 46.4 s | `242f130bb3d464d445e7961ad66cfb48561d08a3f8515527732fd3a62503af58` | 403 / 403 / 403 |
| 2 | 286.1 s | 37.0 s | `53d4390f672363238ab5a2d3340caa29c6790aa704f378bc95c8dceefcd85c03` | 403 / 403 / 403 |

Measured with Playwright Core 1.63.0, Debian Chromium `153.0.8010.52-1~deb13u1` (browser executable SHA-256 `8f75d56e13d6c6f0c745349e11b1a93939c1a7049d6a7ec858f9a5b674af2764`) and QEMU 10.0.13. The local QCOW2 SHA-256 was `669cf94b5d938b288d7a2591503f66aa33276a8c91e03e3a1686e632b366ef14`. These identify the measured inputs; they are not deployment or release-approval pins.

## What a pass means

- Stock Chromium signs in on `files.p0.home.arpa` with separate writer, reader and outsider sessions. Enrollment uses the real issuer, TOTP and verification mail from the actor's private TLS mailbox. The browser trusts the fixture's site CAs; neither TLS nor the Chromium sandbox is disabled. Only the web edge and private mail port are forwarded to loopback on a restricted QEMU network.
- The writer creates a private library, uploads new bytes using the file chooser, and grants the named reader **Read-Only**, not a public link. The reader opens “Shared with me” and independently downloads a byte-for-byte match (SHA-256).
- To check server-side write enforcement, the writer briefly grants **Read-Write**. The reader opens a normal new-folder dialog. The writer returns the grant to **Read-Only** before the reader clicks Submit. The browser's resulting write must be refused with **403**, the folder must remain absent, and the owner's original download must still match. A missing toolbar alone would not prove this.
- The outsider and, after revocation, the reader in a **new browser context** both get Seafile's “Unable to view file” page at the known preview URL. That HTML can return 200, so the test also opens the real file-server download URL and requires **403 Permission denied**. It does not test replaying an offline copy or expiring a previously issued bearer link.

No Seafile API client or stub drives the workflow. Guest administration is limited to new-site commissioning, temporary private transport and the existing `owner-access` helper. Do not enable browser protocol/debug logging on runs that handle these temporary passwords.

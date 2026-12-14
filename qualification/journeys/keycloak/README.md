# Keycloak: enroll, return, sign out

**Passed twice on fresh Debian sites** through the native Keycloak 26.8.1 account console. The commissioned owner started with a temporary password, an unverified local mailbox and required TOTP enrollment. Chromium followed the private email action link; the console's own personal-info response then returned the expected account ID, email and `emailVerified=true` with the Personal info heading visible. No admin API set the password, verified flag or OTP.

After **Sign out** through the console's user menu, the issuer logout endpoint was contacted and its realm session cookie disappeared. In a new browser context the same subject signed in with the rotated password and an actual TOTP challenge. That session reached the protected Prometheus query UI through SSO. After a second issuer logout, the driver separately visited the gateway's native `/oauth2/sign_out`, checked its app cookie was gone, and reopened the protected page. It showed the issuer's username prompt, not the query UI. This does **not** claim that issuer logout alone revokes downstream app sessions.

## Evidence

The base [Keycloak-only diagnostic selection](../../../release/p0-qual-keycloak.json) lacks mail and a consumer app. This journey reused the [scoped Prometheus selection](../../../release/p0-qual-prometheus.json) with its private verification mailbox, trusted browser TLS and protected app. QCOW2 SHA-256 `b185883de68acc1e2d5507747e9ea3774505659bf0f97786e3bfd1760d1b1485`; Keycloak image config `dbca484bc70bb9dda94ccf90e0f930b2a1fa240f6112f649ec96cdeee55e9a73`.

| Fresh site | VM ready | Stable subject across enrollment and fresh login | Exit |
|---|---:|---|---:|
| 3 | 127 s | `e441c465-d405-4b52-a61f-10d4d26c9a89` | 0 |
| 4 | 128 s | `17c19ecc-4b06-40f1-bc9e-ec94043fa9e9` | 0 |

The first two attempts enrolled the owner but missed the menu toggle; neither counted. No recovery, admin-console, or separate mobile qualification is implied. Enrollment secrets and sessions stayed in disposable clients.

With the [browser prerequisites](../seafile/README.md), repeat once per new site:

```sh
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/keycloak/run.py "$image" "$private_scratch"
```

## Opt-in virtio-mem diagnostic

Use a SHA-256-pinned **private Prometheus SSO** image, not the full stack. This diagnostic boots at 6 GiB and grows in 2 GiB steps to 12 GiB. Each request needs guest `MemAvailable` below 2 GiB and enough host `MemAvailable` to cover the whole increment while retaining 8 GiB. It confirms both QEMU's attached size and Debian's `MemTotal`, and does not shrink the VM. Controlled allocations are confined to the disposable guest, with a guard before exhaustion. A new Chromium sign-in and authenticated Prometheus queries check service continuity; the host receives numeric memory statistics and fixed results only.

```sh
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/keycloak/virtio-mem.py \
  "$image" "$new_private_run_dir" --sha256 "$image_sha256"
```

The fresh site is private, uses loopback forwards only, and keeps its readiness, user action, memory changes and clean shutdown separate in `evidence.jsonl`. This proves resizing under this scoped workload, not a full-stack memory minimum or a change to the full-stack admission policy.

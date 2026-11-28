# Full-5 private VM witness

**Result:** the compiled 42-entry appliance reached native readiness on fresh install, reboot and an independent encrypted restore. This is **not** a pass for the 88 applicable application variants.

- Product revision: `750b6e7`; standalone Debian 13 UEFI root QCOW2 SHA-256 `40e2c559037f25fa611779f11aecb68b47fd639cc5f07e6327aae50911d4a2a0`.
- Test: `image/test-commission-ovmf.py` on QEMU/KVM with OVMF, `-nic none`, read-only release and a new 96 GiB ext4 P0SITE. The same fresh disk first refused startup without explicit commissioning policy. Neither later boot had a commissioning policy injected.

| Phase | Daemons ready | Initializers | Runtime files verified | Failed / blocked |
|---|---:|---|---:|---:|
| Commissioned | 79 | 56 completed | 305 | 0 / 0 |
| Reboot | 79 | 56 prior completions; none replayed | 305 | 0 / 0 |
| Independent restore | 79 | 56 prior completions; none replayed | 305 | 0 / 0 |

All three serving phases verified the original commissioned owner in Keycloak’s DB, private CA/hostname issuer discovery, anonymous denial, an authorized BookStack API read, qBittorrent login/version/logout with rejected cookie replay, the ERP serving endpoint and scoped TLS database cutover, and the portal redirect to the private Keycloak PKCE login. That redirect is **not** an authenticated portal session. The Mastodon RSS handoff was present and the publisher disabled. Native OpenBao was intentionally uninitialized/sealed; Kopia remained manual.

The recovery witness cold-encrypted the stopped disk to an age recipient. A wrong identity failed without publishing a restore; the correct identity produced an independent single-link, byte-exact raw disk; restoring to an occupied name was refused. Only the independent disk and read-only release were attached on the recovery boot. Clean shutdown, offline `e2fsck -fn`, and unchanged source and root hashes were required for the final PASS. No claim about a restored application's own data follows solely from those filesystem checks.

## Application qualification is separate

For the subsequent Caddy diagnosis, rebuilt image and Android tests, see [the Full-6 UI witness](full-6-ui.md). The results below describe Full-5 only.

The first sandboxed Chromium attempt reached Keycloak’s native TOTP setup on a **different blank disposable site**. It failed before recording a successful enrollment: the selected Keycloak 26.8.1 theme distinguishes its hidden form value from the Base32 manual entry key. The original intent was preserved and not replayed. The revised guest runner uses the native manual setup link and requires original-subject UserInfo and anonymous denial, not just a successful form submission. A subsequent blank-site browser run had no credential handoff or first-use intent. After shutdown its clean 64 GiB filesystem had 56/61 selected OCI IDs and no initializer starts; the cause of the incomplete import was not recorded. A separate new site, run without the competing archive I/O, reached the verified issuer and the native manual TOTP key. The runner kept that key in its protected fixture but failed before completing its TOTP/session/anonymous-denial checks, so first-use **did not pass**. A further blank-site run with the pinned, instrumented runner narrowed the failure: the account console made its native OIDC token POST, but the response was not HTTP 200. No successful exchange or authenticated UserInfo assertion was recorded. The exact server rejection is not yet established. None of the uncertain first-use attempts was repeated. A successful install, reboot or restore in the table above does not demonstrate those browser assertions.

In isolation, the same selected Keycloak 26.8.1 distribution, public guest realm projection and sandboxed Chromium completed manual TOTP enrollment and required password change, obtained the expected subject from UserInfo, and rejected anonymous access. Another fresh fixture demonstrated repeat sign-in with its own registered authenticator. These were new disposable H2-backed realms with private TLS, **not** the integrated PostgreSQL/Caddy VM, reboot or encrypted restore. The account console's separate profile/locale API did not establish a working Personal Info page, and it is not one of the runner's assertions. No role or token scope was added to make it pass.

See [the per-product gaps](guest-journey-gaps.md) and `qualification/scripts/guest-case-inventory.py --json` for the exact unqualified app assertions. In particular, no Android run, authenticated portal journey, initialized OpenBao workflow, or Prometheus historical-sample comparison was part of this witness. No operator login, password, device or MFA was used. The private run directory and its disks, keys and browser fixtures are not release artifacts.

# Debian VM from the canonical graph

[`release/p0-canonical-pair.json`](../release/p0-canonical-pair.json) selects the existing [`private-caddy` r1](../graph/resources/fragments/v3/caddy/r1/fragment.yaml) and [`shared-valkey-acl` r2](../graph/resources/fragments/v3/valkey/r2/fragment.yaml). Caddy r1 is the standalone revision; later revisions depend on actual identity/search providers and their inputs. The pair does not impersonate those providers.

The off-guest compiler projects the selected canonical INSTALL processes with their acquired OCI image identities. The canonical Quadlet renderer binds those processes to Debian guest paths. Debian's native Podman generator and systemd start the resulting units. There is no separate VM service catalog, ABI slice compiler, or guest `p0-runtime` JAR.

## Build

Run from the product checkout with Java 21, Gradle wrapper dependencies, `skopeo`, and the Debian QCOW2 assembly tools (`fakeroot`, `mksquashfs`, GRUB EFI tools, `sfdisk`, `mkfs.fat`, `mtools`, `qemu-img`). Supply the Debian base tar and local `caddy.oci` and `valkey.oci` archives. `release/downloaded-candidate-inventory.json` records the upstream artifact references; the compiler reads actual image identifiers from the supplied archives. It does not use the host Podman store. To prepare a base separately in a root-capable Debian build environment, use `image/build-debian13-base.sh DEBIAN_SNAPSHOT SECURITY_SNAPSHOT NEW_BASE_TAR`.

```sh
umask 077
image/build-profile.sh image release/p0-canonical-pair.json "$oci_dir" "$out/release" "$base_tar" "$epoch"
# Outputs: $out/release/p0-debian13.qcow2 and $out/release/bundle/
```

For just the off-guest output, use `image/build-profile.sh bundle SELECTION OCI_DIR NEW_OUTPUT_DIR`. Inspect `bundle/units/`, `volumes.tsv`, `services.list` and `images/`. The selection names canonical fragments; it does not specify service commands, construct a second graph, or provide credentials.

For the **full 40 entries**, use `release/p0-canonical-full.json` in the same command and supply all 47 selected archives. It produces 115 services (including 52 initializers) and packages Kopia as a manual task. [Wiki.js](../docs/private-wikijs.md) is the member handbook; Portal is deferred, and Huly and BookStack are no longer selected. Use a fresh site; this is not an in-place upgrade or content migration. The compiler proves the Mastodon Lua and ERP source inputs against the selected archives without executing their contents. `bundle/site-pki.tsv` and `bundle/site-render.tsv` contain first-boot recipes, **not private keys or usable grants**. Use `python3 image/tests/check-input-bindings.py "$bundle"` to cross-check actual source files and consumer mounts; `awk -F '\t' '$5 == "site" {print $3, $1, $4}' "$bundle/inputs.tsv"` lists the remaining external and post-enrollment inputs. See [guest input ownership and lifecycle](guest/README.md).

The full selection has first-boot producers for every input except the post-enrollment RSS token ledger. It ships the Caddy route policy, scoped grants and native issuer programs, **not** a preclaimed site. First boot without operator policy reports `site is unclaimed` before starting the full target. A policy for the actual site allows provisioning and the ordered native jobs to proceed; it does not declare them successful. See [first-owner commissioning](commissioning.md). Build hosts for the full image also need a Debian/amd64 C compiler and OpenSSL/libxcrypt development files for the small native password-verifier helper.

`image/test-commission-ovmf.py FULL_IMAGE NEW_RUN_DIR --planka-notice DISPOSABLE_NOTICE --accept-disposable-qbt-notice` boots the actual full image with no NIC: first without policy, then with explicit disposable policy on the same disk. It reports native systemd outcomes and input metadata without logging tokens. For the full selection the ready witness also expects a read-only Keycloak owner check, private TLS issuer discovery, anonymous edge denial, native Wiki.js health over the private HTTPS route with the setup endpoint denied, native qBittorrent login/version/logout with session revocation, and ERP's CA-verified HTTPS ping and bounded post-cutover SQL grant. Historical 135-unit images instead require the BookStack API grant and Portal redirect (`--expect-units 135`). A health check is not a member workflow. Systemd readiness is reported separately from these checks. The observer also reports sealed/initialized state from native `bao status` without initializing or unsealing OpenBao; for RSS it checks the issued ledger against the handoff and verifies the publisher remains disabled. Use `--reboot --cold-restore` to repeat on reboot and independently decrypted storage; the 96 GiB test disk needs space for both an age archive and restore. A partial result is an error, not a full-service pass. `image/test-site-mount-ovmf.py` witnesses just mount and boot. Separately, `image/test-site-pki-ovmf.py POSTGRES_FORGEJO_IMAGE NEW_RUN_DIR` checks fresh boot, reboot and independent encrypted cold restore, native Forgejo readiness and a PostgreSQL `verify-full` login with Forgejo’s credential. Neither witness qualifies the full stack.

An optional `--prometheus-history` check on a new `--reboot --cold-restore` run projects one [Prometheus historical-samples assertion](tests/qualify-observability.md): compare a naturally scraped sample's value and raw timestamp at the original time across all three boots. This is a read-only partial check, not a Prometheus workflow pass. It does not apply retrospectively to a run that did not capture the sample.

### Test first login without involving the operator

Use `image/test-private-browser-transport.py` with the existing qualification runner on a **separate blank disposable site**. A real first login consumes Keycloak's required actions, so it must not mutate the fresh-state oracles on the commission/restore disk. There is no VM NIC or host network listener. Supply a local Chromium ELF and its trusted SHA-256, and a locally available Node Playwright module; the browser must run sandboxed and validate the disposable site's CA. With the release and tool paths chosen, the test itself provisions the disposable policy and protected credentials—no operator password, QR scan, profile or MFA device is used.

```sh
python3 image/test-private-browser-transport.py "$root_image" "$new_run" \
  --planka-notice "$disposable_notice" --accept-disposable-qbt-notice --browser "$chromium_elf" -- \
  /usr/bin/python3 -IB "$PWD/qualification/runners/guest_keycloak_browser.py" \
    --fixture /tmp/p0-keycloak --phase first-use --chromium "$chromium_elf" \
    --chromium-sha256 "$chromium_sha256" --playwright-module "$playwright_module"
```

Expect the native password change, TOTP enrollment and authorized original-subject readback, anonymous denial, a `keycloak/first-use.result.json` under the private run directory, and a clean guest shutdown. An intent without a result is not a pass and must not be replayed. The run directory contains **disposable credentials**; do not publish or copy it into the repository. This command covers first use; it is not proof of browser sign-in after independent restore or of any other application's workflow. See [the guest case inventory](../qualification/README.md#which-cases-apply-to-the-guest) for the rest of the suite.

For the **three-phase Keycloak journey**, start with another new directory. The launcher selects the pinned qualification runner itself; it accepts neither a command override nor an existing disk. It verifies the original CA, served certificate, subject and policy, and requires the recorded semantic assertions for each phase. Reboot and restore have no policy injection or initial-password handoff. Budget space for the original site, an encrypted full-size archive and an independent full-size restore; cold backup needs filesystem write leases and `O_TMPFILE`.

```sh
python3 image/test-private-browser-transport.py "$root_image" "$new_cycle_run" \
  --planka-notice "$disposable_notice" --accept-disposable-qbt-notice --browser "$chromium_elf" \
  --lifecycle --site-gib 64 --chromium-sha256 "$chromium_sha256" --playwright-module "$playwright_module" \
  --recovery-store "$private_recovery_store"
```

If the source volume cannot also hold a full encrypted disk and independent restore, `--new-recovery-dir /absolute/private-parent/new-name` keeps only those recovery artifacts on a separate filesystem. The existing parent must be owned and mode `0700`, and the destination must not already exist. Treat it as sensitive: it includes the restored site. The recovery key is held only in the separate [`--recovery-store`](cold-recovery.md#planned-recovery-key-at-first-site-start).

For a **new full guest** only, add `--searxng --runner-seconds 420` to the lifecycle command above. This does not replace the named Keycloak witness or introduce a command override. It adds an independent browser budget per boot and runs the SearXNG journey over the same relay, only after checking that phase's Keycloak witness. Omitting the flag keeps the original `H`/`I`/`V` handoffs and lifecycle behavior. Use an immutable, reviewed checkout and trusted local Chromium and Playwright installations; the opt-in path pins the first-party Python and Node runner closure and preserves the standalone Keycloak pin.

- The compiler's `CanonicalGraphCaddyfile.guestPolicyTemplate()` selects the pinned `canonical/r10/generated-caddy.json`. `GuestIngressInputs` rebases the hosts and retains the `internal` issuer policy for `keycloak-auth` and `websearch`; `auth` is in the mounted-leaf set (`identity-web.pem`) and excluded from automatic issuance. The opt-in observer sends one bounded public frame after `I`/`V`: exact leaf DER hashes for those three served TLS names and the Caddy local public CA for the first two. It does not substitute that CA for the original identity CA. The browser runner preflights the fixed SNI names using the assigned CA, exact DNS SAN and DER pin before browser admission, then uses isolated NSS trust without a TLS bypass. Direct issuer requests recheck the pinned leaf before sending HTTP. Pins and CA bytes must match the first boot on reboot and restore.
- The browser enters the real `websearch` GROUP route (not the `search` OpenSearch host), uses the enrolled owner's password and native TOTP via the stock gateway, and verifies the original identity with issuer UserInfo. It submits the native `otter` search and checks both visible title/link pairs, CSV refusal via GET and POST, and anonymous search redirection to a clean Keycloak login. It does not follow result links or test a signed-in non-group user. The original-results record stores a digest, not URLs or query traffic. Preserve all run material privately; a failed intent is not replayable.
- Checked SearXNG records do not substitute for initializer settlement, clean shutdown, filesystem checks or independent cold restore. Historical QClient binding remains `not-established`; this is not an A12 or full-stack qualification result.

Offline regression and synthetic browser tests (no VM):

```sh
bash image/tests/private-browser-searxng/run-local.sh "$short_private_scratch" \
  "$chromium_elf" "$playwright_module" "$chromium_sha256"
```

Run this as the unprivileged owner. The harness uses a private loopback-only namespace and hides host `/tmp` and `/run`. The synthetic install/reboot/restore labels exercise TLS, a SQLite FTS fixture, sandboxed Chromium and evidence admission; they are **not** guest boots, real Keycloak/Caddy/SearXNG service checks or disk restores.

## Run and verify

Boot the UEFI QCOW2 read-only with OVMF and a separate writable, partitionless ext4 raw disk labelled `P0SITE`. Use a **fresh** disposable disk for this pair, not a previous ABI slice or a production site's disk. No migration from old ABI storage is claimed. Keep the OCI cache, graph-declared volumes and site inputs on the site disk. On first boot the guest provisions private service inputs, including distinct random Valkey health and application credentials. No secrets are part of the root release or compiled bundle. This pair has no published port, credential in QEMU arguments, or public ingress. The HTTP request in the smoke test is made inside Caddy's container.

```sh
python3 image/test-canonical-pair-ovmf.py "$out/release/p0-debian13.qcow2" "$out/vm-proof"
```

The diagnostic provides fresh firmware variables, a blank site, no NIC, and an in-guest observer. It checks Caddy HTTP, authenticated Valkey operations and anonymous denial, persistence across reboot and [encrypted cold recovery](cold-recovery.md). `image/test-uefi-qcow2.sh "$out/release/bundle"` is a separate offline layout/reproducibility check using a synthetic Debian base. These tests concern this pair, not full-service qualification. To change release content, build a replacement root; there is no legacy slice inbox or sequence-update CLI.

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

## Run and verify

Boot the UEFI QCOW2 read-only with OVMF and a separate writable, partitionless ext4 raw disk labelled `P0SITE`. Use a **fresh** disposable disk for this pair, not a previous ABI slice or a production site's disk. No migration from old ABI storage is claimed. Keep the OCI cache, graph-declared volumes and site inputs on the site disk. On first boot the guest provisions private service inputs, including distinct random Valkey health and application credentials. No secrets are part of the root release or compiled bundle. This pair has no published port, credential in QEMU arguments, or public ingress. The HTTP request in the smoke test is made inside Caddy's container.

```sh
python3 image/test-canonical-pair-ovmf.py "$out/release/p0-debian13.qcow2" "$out/vm-proof"
```

The diagnostic provides fresh firmware variables, a blank site, no NIC, and an in-guest observer. It checks Caddy HTTP, authenticated Valkey operations and anonymous denial, persistence across reboot and [encrypted cold recovery](cold-recovery.md). `image/test-uefi-qcow2.sh "$out/release/bundle"` is a separate offline layout/reproducibility check using a synthetic Debian base. These tests concern this pair, not full-service qualification. To change release content, build a replacement root; there is no legacy slice inbox or sequence-update CLI.

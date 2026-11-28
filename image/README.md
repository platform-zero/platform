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

For selections using PostgreSQL r1, `bundle/site-pki.tsv` lists first-boot TLS outputs, **not keys or certificates**. The image ships OpenSSL and the site provisioner. The private issuer is created only on the writable site disk and is part of whole-site recovery. See [guest input ownership and lifecycle](guest/README.md). `image/tests/test-site-pki.sh FULL_BUNDLE` tests the PostgreSQL/Firefly CA relationship; `image/test-site-pki-ovmf.py POSTGRES_FORGEJO_IMAGE NEW_RUN_DIR` tests first boot, reboot and encrypted cold restore independently of database readiness.

## Run and verify

Boot the UEFI QCOW2 read-only with OVMF and a separate writable, partitionless ext4 raw disk labelled `P0SITE`. Use a **fresh** disposable disk for this pair, not a previous ABI slice or a production site's disk. No migration from old ABI storage is claimed. Keep the OCI cache, graph-declared volumes and site inputs on the site disk. On first boot the guest provisions private service inputs, including distinct random Valkey health and application credentials. No secrets are part of the root release or compiled bundle. This pair has no published port, credential in QEMU arguments, or public ingress. The HTTP request in the smoke test is made inside Caddy's container.

```sh
python3 image/test-canonical-pair-ovmf.py "$out/release/p0-debian13.qcow2" "$out/vm-proof"
```

The diagnostic provides fresh firmware variables, a blank site, no NIC, and an in-guest observer. It checks Caddy HTTP, authenticated Valkey operations and anonymous denial, persistence across reboot and [encrypted cold recovery](cold-recovery.md). `image/test-uefi-qcow2.sh "$out/release/bundle"` is a separate offline layout/reproducibility check using a synthetic Debian base. These tests concern this pair, not full-service qualification. To change release content, build a replacement root; there is no legacy slice inbox or sequence-update CLI.

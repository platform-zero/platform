# P0 Debian 13 appliance slice

The `p0-debian13-amd64` profile is Caddy and Valkey only. Caddy serves a compiled static response on **guest loopback** port 8080; its admin API and automatic HTTPS are off. It runs as a non-root user with `NoNewPrivileges`; the pinned binary's file capability requires retaining `NET_BIND_SERVICE` in its bounding set. Valkey has no host port or network peers and uses AOF on the site disk. The services are independent. There is no public ingress, SSH service, baked login credential, host socket or private workload. The VM root release artifact is an x86-64 UEFI QCOW2 disk, not the legacy controller or a full qualification candidate.

## Compile and assemble off-guest

Use Java 21, `skopeo`, `jq`, and OpenSSL for release preparation. Choose an existing private disk-backed `$out` directory (`umask 077`); do not use a tmpfs for the base tar, OCI archives, or image builds. For unprivileged QCOW2 assembly on Debian 13, use `fakeroot`, `squashfs-tools`, `fdisk` (`sfdisk`), `dosfstools`, `grub-common`, `grub-efi-amd64-bin`, `mtools`, and `qemu-utils`. Pin builder tool versions as well as the reviewed base tar containing the kernel and matching live-boot initrd. To prepare a new base, the separate `build-debian13-base.sh DEBIAN_SNAPSHOT SECURITY_SNAPSHOT OUTPUT_TAR` recipe needs a root-capable amd64 Debian **build environment** with `mmdebstrap` and the Debian archive keyring; assembly from a pinned tar does not run that recipe or need host privileges. Write the base tar to a disk-backed build volume (for example `/var/tmp` on a build VM with a small `/tmp` tmpfs); the recipe stages the Debian tree and initramfs next to the output. Record the `trixie` and `trixie-security` snapshot timestamps, exact input checksums, epoch and tool versions. The checked-in OCI pins are selected linux/amd64 manifests and image IDs from `release/downloaded-candidate-inventory.json`, not tags or an index digest.

```sh
./gradlew :compiler:slice:installDist :runtime:installDist
profile=release/p0-debian13-amd64.json
graph=graph/appliance/p0-debian13-amd64
runtime=runtime/build/install/p0-runtime
mkdir -p "$out/oci"
for service in caddy valkey; do
    ref=$(jq -er --arg s "$service" '.services[$s].source' "$profile") || exit 1
    skopeo --override-os linux --override-arch amd64 copy --preserve-digests \
        "docker://$ref" "oci-archive:$out/oci/$service.oci" || exit 1
done

# One-time release trust setup, in a private off-guest directory. Reuse the key for updates.
(umask 077; openssl genpkey -algorithm ED25519 -outform DER -out "$signing_key")
openssl pkey -inform DER -in "$signing_key" -pubout -outform DER -out "$public_key"
# Use the separately recorded, reviewed base.tar and its checksum. Run assembly unprivileged.
image/build-profile.sh image "$profile" "$graph" "$out/oci" 1 "$signing_key" "$out/initial" \
    "$out/base.tar" "$base_sha256" "$public_key" "$epoch"
# Output: initial/p0-debian13.qcow2, initial/bundle/, and the off-guest graph receipt.
"$runtime/bin/p0-runtime" verify "$out/initial/bundle" "$public_key"
```

The release profile selects exactly two graph revisions under `graph/appliance/p0-debian13-amd64/`. Profile pins bind the fragment bytes, which in turn bind the template bytes. The off-guest planner uses the canonical restricted YAML parser, dependency ordering and typed template evaluator. ABI 1 allows only the reviewed isolated templates and a short literal Caddy response; no other products, dependency edges or arbitrary unit directives are admitted. Keep this reviewed graph and profile with the release.

Both build modes write `graph-inputs.json` and `graph-inputs.sig` **beside**, not inside, the four-member `bundle/`. The signed receipt records profile and resource SHA-256 hashes, revisions and OCI pins, and the SHA-256 of the exact signed bundle manifest (which binds OCI archive bytes). Verify the receipt with `openssl pkeyutl -verify -pubin -keyform DER -inkey "$public_key" -rawin -in graph-inputs.json -sigfile graph-inputs.sig` from the release output directory and compare its `bundleSha256` to `sha256sum bundle/bundle.json`. These are release-side records, not guest admission inputs.

If OCI conversion cannot preserve a selected digest, stop; do not silently substitute a tag or a rewritten manifest. The compiler verifies the manifest, config and layer digests/sizes off-guest and signs exact manifest bytes binding both archive checksums and the generated Quadlets and handlers. The image assembler admits the seed with the specified public key. It copies only the runtime distribution allowlist, the public key and seed onto the Debian base. It does not run Podman on the build host or copy the compiler, graph or qualifier. The private key is never a builder input.

The QCOW2 uses GPT and a FAT32 EFI System Partition (`P0ROOT`). The x86-64 GRUB loader is installed at `\EFI\BOOT\BOOTX64.EFI`: OVMF can discover it with fresh per-VM variables and no saved boot entry. Use x86-64 OVMF with Secure Boot disabled (the EFI loader is unsigned); bundle signature checks still apply. Boot the QCOW2 directly, with no installer media. It carries the kernel, initrd and SquashFS root; live-boot uses a transient overlay. Attach the existing `P0SITE` disk separately. The optional legacy BIOS `.iso` path requires `xorriso` and is not the VM root release artifact.

Assembly is designed to reproduce bytes from the **same pinned base tar**, runtime artifacts, bundle, key, epoch and tool versions. Kernel/initrd generation is in base preparation; independent `mmdebstrap` runs are not assumed byte-identical. Retain the reviewed tar and compare two full QCOW2 hashes before release. The builder never accepts or modifies the site disk.

## Provision and update the site

Attach exactly one ext4 disk labelled `P0SITE`. Provision it offline with a root-owned `0700` filesystem root and a top-level `site-id` file containing a canonical UUID. For a **new** file-backed disk, for example, put `cat /proc/sys/kernel/random/uuid` output in `site-id` under a new staging directory, then use `truncate -s 4G NEW_DISK` and `mke2fs -t ext4 -F -L P0SITE -E root_owner=0:0,root_perms=0700 -d STAGING NEW_DISK`. Never run these commands against an existing site. The runtime refuses to initialize without a mounted, provisioned disk; the Debian boot's transient machine-id is not the site identity.

`p0-appliance.service` admits the root image's seed on first boot. The site disk keeps `site-id`, `state/valkey/`, the signed releases in `bundles/`, an `active` digest pointer, and a separate disposable Podman `oci/` cache. Do not edit the pointer, reuse an identity across sites, or modify the disk with the guest running.

To change the response, create a new Caddy graph revision (copy `caddy/r1` to `caddy/r2`, then change `revision` and `response` in its `fragment.yaml`, leaving the templates untouched). Review the new fragment and update only Caddy's `revision` and fragment `sha256` pin in the release profile. The response is never passed as a CLI argument. Compile with the same signing key and a higher sequence:

```sh
image/build-profile.sh bundle "$profile" "$graph" "$out/oci" 2 "$signing_key" "$out/next"
"$runtime/bin/p0-runtime" verify "$out/next/bundle" "$public_key"
```

With the VM off, stage only the four members of `next/bundle/` in `inbox/` on the site disk; the guest's `p0-update.service` applies it on boot. An operator who already has authorized guest root access can instead run `/opt/p0/bin/p0-runtime update BUNDLE_DIR` without rebooting. Remove or replace an old inbox when staging another update. No root image rebuild is involved.

The runtime checks the signature, ABI, archive checksums and imported image identifiers before switching. It rejects a lower or conflicting sequence and treats the same admitted bundle as a no-op. ABI 1 freezes Valkey's image, unit and data settings across an update. Both services are restarted; the runtime commits the active digest only after both report healthy via Quadlet. On activation failure it attempts to restart the previous bundle and does not revert Valkey data. An interrupted pre-commit switch uses the previous digest at the next boot. Disk writes are trusted local state; this is not protection against a root attacker, disk rollback or a compromised signing key. Keep the signing key offline: a valid signature authorizes system Quadlets. Automatic key rotation and bundle/cache pruning are out of scope.

## Progressive appliance selections

See [Progressive appliance selections](appliance-waves.md) for the typed signed ABI 2 profiles, dependency-ordered VM tests and coverage ledger. The two-service ABI 1 profile remains available.

## Encrypted cold backup and restore

See [Encrypted cold recovery](cold-recovery.md) for the off-guest `cold-site.py` operator path, failure behavior, and an opt-in isolated OVMF recovery test. This is a whole-site cold snapshot, not a live backup or full acceptance.

## Offline checks and VM handoff

```sh
./gradlew --offline :compiler:slice:check :runtime:check :runtime:installDist
shellcheck image/*.sh
# Requires the QCOW2 tools above, Java 21, jq, OpenSSL, Python 3, and libcap2-bin.
image/test-uefi-qcow2.sh runtime/build/install/p0-runtime
```

The source checks use synthetic payloads and a fake host. The QCOW2 check builds two fixture disks, compares bytes, and inspects QCOW2, GPT, the FAT32 ESP, fallback EFI binary and SquashFS without executing firmware. On a separately authorized isolated VM, verify unattended serial boot directly from QCOW2 with fresh OVMF variables (no optical media), root disk replacement with fresh firmware variables and the original `P0SITE` disk, real offline archive import, Caddy loopback and Valkey isolation, and a real Valkey write surviving signed update and reboot under the same `site-id`. Check bad-signature, replay and failed-start behavior with guest Podman. Those are appliance smoke and persistence checks, not backup restore or full qualification. The full-selection compiler and `qualification/` retain their own contracts and cases.

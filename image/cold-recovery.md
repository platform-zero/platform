# Cold site recovery

Back up the **whole stopped site disk**, not files copied out of running containers. The raw partitionless ext4 filesystem labelled `P0SITE` includes the site identity, service configuration and credentials, persistent volumes, OCI cache, and even unused blocks. The release QCOW2 is separate. Keep both in protected storage; the release is not a backup of site data.

## Planned recovery key at first site start

The native Kopia test launcher creates one random `age` identity on first start of a fresh `P0SITE`, before boot. Supply an existing, owner-only (`0700`) store outside the guest and original run directory with `--recovery-store`. The store retains `SITE_UUID/identity.agekey`; the run's `recovery-binding.json` contains only public metadata. Preserve that record separately for recovery. Bind its **public** recipient to the site, not to the shared QCOW2. Backup receives only that recipient; restore obtains the private identity from the store. Before generating a key, a fresh attempt journals the same random claim nonce in its local intent and the store's exclusive `SITE_UUID/claim.json`. A retry must match both claims; a second attempt cannot adopt the existing key just because it has an intent with the same filesystem UUID. Fresh claims also persist the public recipient as `SITE_UUID/recipient.json` in custody before publishing the run binding. If that last acknowledgment is lost, only the matching original identity can finish the claim. A missing recipient commitment and missing run binding together require inspection, never replacement key generation. The published binding and raw restore format are unchanged. Neither reboot nor restore creates keys. This concerns the site archive, not Kopia's repository password or OpenBao shares.

Before claiming host-loss recovery, check that two sites using the same QCOW2 get different recipients, that each retains its own across restart, and that restore succeeds without access to the original run directory. Surviving loss of the physical host additionally requires custody independent of that host. This procedure does not install a systemd unit or timer.

## Current standalone procedure

Shut the guest down normally. Wait for the QEMU process to exit and detach the disk from all consumers. Do not suspend the VM or manually set a clean bit. On a Linux filesystem that supports write leases and `O_TMPFILE`:

```sh
umask 077
# Use the original binding's public recipient and filesystem UUID.
# Keep the digest independently, not just alongside the archive.
cut=$(sha256sum < "$source" | cut -d' ' -f1)
image/cold-site.py backup "$source" "$recipient" "$private/site.age" --expected-source-sha256 "$cut"
# At recovery, supply the retained cut and site UUID, not values from the candidate restore.
image/cold-site.py restore "$private/site.age" "$original_key" "$private/restored.raw" \
  --expected-source-sha256 "$cut" --expected-site-uuid "$disk_uuid"
```

If a preceding workflow already pinned the stopped source, use that digest instead of generating another one. Backup checks the leased inode against the pin before encryption. Restore authenticates into an unnamed inode and checks the ext4 envelope, original filesystem UUID and whole plaintext digest before publishing a **new** file without overwriting an existing one. An older archive can authenticate with the same key and UUID: omitting the digest forfeits the check against that stale cut. The provisioned recovery helper requires the digest and passes both checks. Age alone does not establish freshness or authorship.

### Optional compressed archive for sparse disks

A raw age archive contains every logical byte, including holes. To reduce space and write load, explicitly select zstd **before** encryption. Retain the original logical size in bytes with the independently pinned digest, UUID and archive type. Use the size from the stopped disk, not the compressed file's length, allocated blocks, or a value supplied by the archive.

```sh
bytes=$(stat -c %s -- "$source")
image/cold-site.py backup "$source" "$recipient" "$private/site.zst.age" \
  --zstd --expected-source-sha256 "$cut"
# At recovery use the independently saved bytes, cut and disk_uuid.
image/cold-site.py restore "$private/site.zst.age" "$original_key" "$private/restored.raw" \
  --zstd-size "$bytes" --expected-source-sha256 "$cut" --expected-site-uuid "$disk_uuid"
```

The compressed path requires `zstd` and `prlimit`. It caps output at the declared logical length, checks both processes and the exact length, and publishes only after the same digest and UUID checks. A hole can replace a zero range without changing the disk bytes. There is no format probing or automatic fallback. Allow for incompressible input and verify available space before each operation. In either mode run `e2fsck -fn` on the detached restored disk and require a clean result before boot.

Boot the restored disk with a compatible read-only root. Do not attach the original site, archive or recovery identity. Keep the original site offline when a restored site with the same identity is running. The standalone tool enforces the filesystem envelope, not application/schema compatibility.

For a standalone Workplace data disk, pass `--workplace` to **both** commands. The tool then requires P0WORK instead of P0SITE, the stopped-source digest on both sides, and the original Workplace filesystem UUID for restore. Use a separate recovery binding. Recovering one disk does not establish consistency with Services. The [Matrix sibling rehearsal](../docs/continuous-assurance.md) tests only the retained device against a still-running Services VM.

For the canonical Caddy/Valkey pair, run `python3 image/test-canonical-pair-ovmf.py RELEASE_QCOW2 NEW_PRIVATE_RUN_DIR`. For standalone cold-tool negative cases run `python3 image/test-cold-site.py -v`. Neither procedure is full-stack qualification.

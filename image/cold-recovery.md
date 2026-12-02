# Cold site recovery

Back up the **whole stopped site disk**, not files copied out of running containers. The raw partitionless ext4 filesystem labelled `P0SITE` includes the site identity, service configuration and credentials, persistent volumes, OCI cache, and even unused blocks. The release QCOW2 is separate. Keep both in protected storage; the release is not a backup of site data.

## Planned recovery key at first site start

The qualification launchers create one random `age` identity on first start of a fresh `P0SITE`, before boot. Configure an existing, owner-only (`0700`) store outside the guest and original run directory with `--recovery-store` (direct browser and Kopia launchers) or `P0_SITE_RECOVERY_STORE` (v2 live browser gate). The store retains `SITE_UUID/identity.agekey`; the run's `recovery-binding.json` contains only public metadata. Preserve that record separately for recovery. Bind its **public** recipient to the site, not to the shared QCOW2. Backup receives only that recipient; restore obtains the private identity from the store. Before generating a key, a fresh attempt journals the same random claim nonce in its local intent and the store's exclusive `SITE_UUID/claim.json`. A retry must match both claims; a second attempt cannot adopt the existing key just because it has an intent with the same filesystem UUID. An incomplete claim stops rather than minting a replacement. The published binding and restore format are unchanged. Neither reboot nor restore creates keys. This concerns the site archive, not Kopia's repository password or OpenBao shares.

Before claiming host-loss recovery, check that two sites using the same QCOW2 get different recipients, that each retains its own across restart, and that restore succeeds without access to the original run directory. Surviving loss of the physical host additionally requires custody independent of that host. No new systemd unit, timer or archive format is planned.

## Current standalone procedure

Shut the guest down normally. Wait for the QEMU process to exit and detach the disk from all consumers. Do not suspend the VM or manually set a clean bit. On a Linux filesystem that supports write leases and `O_TMPFILE`:

```sh
umask 077
# Use an existing protected recovery identity or generate one outside the VM.
age-keygen -o "$key_dir/recovery.key"
recipient=$(age-keygen -y "$key_dir/recovery.key")
image/cold-site.py backup "$source" "$recipient" "$private/site.age"
image/cold-site.py restore "$private/site.age" "$key_dir/recovery.key" "$private/restored.raw"
```

Backup holds an exclusive cold lease. When a preceding workflow already pinned the stopped source, pass `--expected-source-sha256 SHA256` to check the leased inode against that digest before encryption. This verifies bytes, not peer absence or the authority of the pin. Restore authenticates decryption into an unnamed inode, checks the ext4 envelope and then publishes a **new** raw file without overwriting an existing one. Wrong keys and tampering do not publish a target. Age alone does not establish archive freshness or who created it.

Boot the restored disk with a compatible read-only root. Do not attach the original site, archive or recovery identity. Keep the original site offline when a restored site with the same identity is running. The standalone tool enforces the filesystem envelope, not application/schema compatibility.

For the canonical Caddy/Valkey pair, run `python3 image/test-canonical-pair-ovmf.py RELEASE_QCOW2 NEW_PRIVATE_RUN_DIR`. For standalone cold-tool negative cases run `python3 image/test-cold-site.py -v`. Neither procedure is full-stack qualification.

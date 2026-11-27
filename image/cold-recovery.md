# Encrypted cold recovery: Debian 13 Caddy + Valkey

This is an off-guest recovery path for the graph-built `p0-debian13-amd64` appliance. It copies **one complete, clean, standalone raw `P0SITE` disk** using native X25519 `age` authenticated encryption. The archive contains the site UUID, active pointer, signed bundles, Valkey AOF, inbox, OCI cache, and all other disk blocks. It is not an application-level export, a live snapshot, an incremental backup, or full acceptance. The UEFI release QCOW2 and recovery identity are separate from the archive.

## Requirements and boundary

- Linux, Python 3, `age` / `age-keygen`, and e2fsprogs for the optional filesystem check. Use a private, persistent local disk-backed workspace on a filesystem supporting Linux file leases and `O_TMPFILE` (for example ext4). No host sudo, mount, block device, or loop setup is needed. Use single-link owner-only (`0600`) files and a private (`0700`) output directory.
- The site is a partitionless, journaled ext4 `P0SITE` filling a regular raw file, 4 MiB–12 GiB. No QCOW2 site snapshots, backing files, or network filesystems. Keep sufficient space for an archive slightly larger than the complete logical disk and a full-size restored raw file; holes are not preserved. The tool preflights space on the output filesystem before invoking age. Free/deleted blocks, old bundles, and the disposable image cache are included and must be treated as sensitive.
- Keep the native age recovery identity in separate protected custody; the backup operator needs only its public recipient. Do not copy the identity to the guest, archive, evidence output, or QEMU arguments. Preserve independently trusted hashes of the release QCOW2 and encrypted archive if using them for custody/rollback checks. Age authenticates the ciphertext and detects the wrong identity and tampering; someone with the public recipient can still create a new valid archive for that recipient. It does not establish provenance or freshness. The guest independently verifies the active bundle against the release trust key, not the whole site disk.

## Back up after a clean shutdown

1. Record the expected site UUID, active signed bundle manifest SHA-256 and sequence, served Caddy response, and a digest of any Valkey witness you will check. Do not log private data. Use a compatible, trusted release QCOW2. If the inbox contains an unapplied update, resolve it before starting: recovery preserves the inbox, including what it would try to apply at next boot.
2. **Shut the guest down normally and wait for the VM process to exit.** A paused, suspended, or hibernated VM is not cold. Check the guest cleanly unmounted `/var/lib/p0`. Keep the site detached from *all* guests, mounts, and other consumers during backup. Optional while detached: `e2fsck -fn "$source"` (read-only); stop on errors. The tool enforces a Linux exclusive write lease while checking and reading the source and aborts if the lease cannot be obtained or is broken. It also refuses dirty ext4 / journal replay markers; that check is not a full filesystem audit.
3. Encrypt to a **new** archive. For a disposable example, create the identity once, elsewhere, and use just its public recipient for the backup:

```sh
umask 077
# $key_dir and $run are existing mode-0700 directories on persistent disks.
# $source is your stopped, disconnected, private, raw P0SITE file.
age-keygen -o "$key_dir/site-recovery.key"
recipient=$(age-keygen -y "$key_dir/site-recovery.key")
image/cold-site.py backup "$source" "$recipient" "$run/site.age"
sha256sum "$run/site.age"  # record with trusted custody; this is not required to decrypt
```

The tool streams from the held raw file to `age`; it does not checkpoint or modify the source. Do not bypass a cold-lease refusal or run a backup from a shared/mounted file. If the guest shut down uncleanly, boot and shut down normally before retrying; do not force a clean bit.

## Restore to a new disk and boot in isolation

1. With the source offline, restore using **only the encrypted archive for site contents**. The destination must not exist, even as an empty file. The tool creates a new unnamed raw inode, verifies that it is blank, and streams authenticated decryption to it. After successful age verification and a clean ext4 envelope check, it syncs and publishes the disk atomically without replacing any existing path. Wrong identity, corruption, and interrupted decryption do not publish a plaintext path. Unnamed staging still uses plaintext blocks on the work volume; it is not secure erasure. Use a protected host disk and keep the resulting raw disk private.

```sh
image/cold-site.py restore "$run/site.age" "$key_dir/site-recovery.key" "$run/restored.raw"
e2fsck -fn "$run/restored.raw"  # optional, while detached; stop on errors
```

2. Attach only the trusted read-only release QCOW2 and the writable **restored** raw disk. Do not attach the original disk, archive, recovery identity, or any shared writable mount. Example for a disposable x86-64 Debian host with KVM/OVMF; use fresh firmware variables and no NIC:

```sh
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$run/restore.vars.fd"
qemu-system-x86_64 -nodefaults -machine q35,accel=kvm -cpu host -m 2048 -smp 2 \
    -display none -monitor none -serial stdio -nic none \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
    -drive "if=pflash,format=raw,file=$run/restore.vars.fd" \
    -drive "if=virtio,format=qcow2,readonly=on,file=$release_qcow2" \
    -drive "if=virtio,format=raw,file=$run/restored.raw"
```

3. Check the serial runtime admission for the expected sequence/hash. With a separately authorized guest observation path, verify both services healthy, the preserved UUID, the signed bundle, the HTTP body at guest loopback, and the Valkey witness. Keep the original site offline; do not run two sites with the same UUID on a serving network. Cleanly stop the restored VM when finished.

## Tests and evidence

Use a private persistent `$scratch` directory and Java is not needed on the host for these tests. The offline tests use real age and synthetic ext4 disks:

```sh
TMPDIR="$scratch" python3 image/test-cold-site.py -v
shellcheck image/tests/cold-site-probe.sh
```

For **authorized local disposable testing only**, the OVMF harness needs KVM/QEMU, Debian's OVMF files, e2fsprogs, Python 3.11+, and at least 6 GiB free on the run filesystem. It uses two vCPUs, 2 GiB guest memory, one VM at a time, and a fresh 1 GiB site. Use a known graph-built release root and a higher-sequence signed bundle trusted by that root (one with a known graph response). Use a new run directory name with an existing private persistent parent. It is retained for evidence, alongside source, archive, disposable key, and restored disk:

```sh
umask 077
python3 image/test-cold-recovery-ovmf.py "$release_qcow2" "$signed_update_dir/bundle" \
    'P0 graph update 2' "$scratch/recovery-run" > "$scratch/recovery-run.log" 2>&1
```

The harness provisions only the fresh source and writes random Valkey data from inside that guest. It attempts backup while QEMU still holds the file (must fail), requests normal poweroff, checks clean unmount and `e2fsck -fn`, then backs up. It rejects a different key, a flipped final ciphertext byte, and an existing destination without publishing or clobbering a target. The fresh raw restore must match the cold source hash before boot and use a distinct inode. The release-only restored boot has no observer and checks runtime admission. Separate diagnostic boots inject **test code only** through SMBIOS, with no auxiliary disk, data values, or credentials for recovery in the guest. The observer verifies active bundle signature/sequence, both units and container health, actual Caddy HTTP, and SHA-256 digests of real Valkey values. It performs a restore-only write, reads it after another reboot, and recomputes the offline source hash to prove the source never changed. Only digest witnesses and non-secret service/site identifiers are logged. QEMU commands, fresh OVMF variables, serial logs, and hash evidence are persisted in the private run directory. This smoke is not production key handling, disaster-recovery policy, or full acceptance.

# Cold site recovery

Back up the **whole stopped site disk**, not files copied out of running containers. The raw partitionless ext4 filesystem labelled `P0SITE` includes the site identity, service configuration and credentials, persistent volumes, OCI cache, and even unused blocks. The release QCOW2 is separate. Keep both in protected storage; the release is not a backup of site data.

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

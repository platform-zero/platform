# Full-5 private VM witness

The compiled 42-entry appliance reached native readiness on fresh install, reboot and independent encrypted restore. Product revision: `750b6e7`; standalone Debian 13 UEFI root QCOW2 SHA-256 `40e2c559037f25fa611779f11aecb68b47fd639cc5f07e6327aae50911d4a2a0`.

`image/test-commission-ovmf.py` used QEMU/KVM with OVMF, `-nic none`, a read-only release and a new 96 GiB ext4 P0SITE. The fresh disk first refused startup without explicit commissioning policy. Neither later boot received a commissioning policy.

| Phase | Daemons ready | Initializers | Runtime files verified | Failed / blocked |
|---|---:|---|---:|---:|
| Commissioned | 79 | 56 completed | 305 | 0 / 0 |
| Reboot | 79 | 56 prior completions; none replayed | 305 | 0 / 0 |
| Independent restore | 79 | 56 prior completions; none replayed | 305 | 0 / 0 |

Each serving phase checked the original commissioned owner in Keycloak’s DB, private TLS issuer discovery, anonymous denial, an authorized BookStack API read, qBittorrent login/version/logout with rejected cookie replay, the ERP serving endpoint and scoped TLS database cutover, and the portal redirect. The Mastodon RSS handoff was present and the publisher disabled. OpenBao remained uninitialized/sealed; Kopia remained manual.

The recovery witness cold-encrypted the stopped disk to an age recipient. A wrong identity failed without publishing a restore; the correct identity produced an independent single-link, byte-exact raw disk. Restoring to an occupied name was refused. Only the independent disk and read-only release were attached on the recovery boot. Clean shutdown, offline `e2fsck -fn`, and unchanged source and root hashes were required. These are native observations for this image, not proof of an end-user workflow.

# Wave 10: Notebook and qBittorrent cold-state witness

`release/p0-appliance-wave10.json` adds only the pinned native Jupyter Notebook projection to wave 9: 16 daemons and the existing Kopia task. It does not select Hub, BookStack, CrowdSec or any new database.

## Historical run (not approval of the current appliance)

- Direct signed admission from a read-only release QCOW2 on fresh 12 GiB P0SITE, guest without NIC, 4 GiB/2 vCPU. The first disposable site with ext4's default 5% reserved blocks refused the last import. A fresh 1%-reserved site passed the same guard at 255.599962 s. No import cap, FAT32 layout or cold format change. SquashFS 2,638.40 MiB; QCOW2 2,827,616,256 bytes.
- The source created a native Notebook and ran its kernel (42); qBittorrent exercised native auth and wrote a synthetic 131,072-byte trackerless transfer. The encrypted archive restored into a distinct blank inode; its plaintext digest initially matched the stopped source. Only the restored disk and the same read-only release were attached to the restored guest (no source, key, archive, NIC or shared mount).
- Restored admission took 44.008757 s. The saved notebook re-opened and re-executed (42), including native token/unauthenticated operation negatives. qBittorrent verified the completed torrent and file SHA-256 `fa43239bcee7b97ca62f007cc68487560a39e19f74f3dde7486db3f98df8e471`, without the seeder. Source and root digests were unchanged. Other applications were admitted, not re-probed for this recovery.
- Manifest `21a03771f9146af27e94cada5ba7747b633b21f3b81719b94c9fdaa277d238fc`; QCOW2 `9d2e237fdba46b2e60466f5e653e4134ddf61f3406f55452cc99cefebde971a6`. Private evidence: `~/.local/state/p0-smoke/seed10.rGgH/proof2.log`, `proof2/` and `release/`. Proof budget: 38 GiB beyond the 80 GiB reserve, including one site, archive and isolated restored disk.

The independent BookStack TLS/schema and Valkey ACL fixture was signed and admitted; the functional observer is still incomplete. The signed CrowdSec fixture built but the host memory preflight refused its VM run. Neither fixture has recovery or canonical admission credit. BookStack uses native local credentials, not SSO, and the Valkey observer uses synthetic clients, not Seafile or ERPNext.

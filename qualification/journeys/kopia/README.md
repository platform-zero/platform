# Kopia: restore the operator's original file

**Passed twice on fresh Debian sites.** The operator entry point is `/usr/libexec/p0/kopia-task`, not a daemon or a browser. Each site started with an empty repository and separate out-of-band credentials. The task initialized the repository once, rejected a second init, and snapshotted a closed synthetic export. After deleting the export and rebooting, the original snapshot was still listed. A wrong repository password was refused; the correct password verified the snapshot and restored its recorded root object into a new staging directory. The original and recovered SHA-256 matched. Listing, verification and restore left the repository fingerprint unchanged (names, modes, owners and file contents).

[Run driver](run.py) · [shipped CLI lifecycle test](../../../image/test-kopia-manual-ovmf.py) · [independent offline reviewer](../../../image/tests/review-kopia-manual.py) · [one-fragment selection](../../../release/p0-qual-kopia.json).

The harness uses an encrypted copy of the stopped test disk to give the restore VM an independent repository. That copy **does not contain the source export**: the reviewer lists staging on both stopped disks and reads the recovered file only on the restore disk. No repository reinitialization, application dump, scheduled job, network service, or production whole-VM recovery is claimed by this result.

## Reproduce

Build `release/p0-qual-kopia.json` with the [VM build interface](../../../image/README.md). Use a standalone, non-writable QCOW2, its expected SHA-256, and an existing private scratch directory with a short path, Linux file leases, and more than 14 GiB free per run. The wrapper creates new disks and credentials each invocation. Run twice:

```sh
PATH="/usr/sbin:/usr/bin:$PATH" python3 -B qualification/journeys/kopia/run.py "$image" "$image_sha256" "$private_scratch"
```

The final JSON line appears only after clean guest shutdowns, offline filesystem and receipt checks, byte readback, and disposal of the run's disks, archive and keys. The temporary recovery identity is for these throwaway sites only.

## Recorded results

Kopia `0.23.1`, image config `3033ab0726ec64ff091d7f584f52987390e59eb7d30ca16bd36fcdc34c58ad96`; Debian QCOW2 SHA-256 `b14cf968f413fe3f5ab69cc30def2c2abd2c0e8c35d45eba1e329c4d93c68e7c`.

Both sites deliberately use the same 60-byte test file (SHA-256 `577110b4ae4529479f034bfbd23cff48dc99a30078867516979d467f70428888`), but different site identities, repositories and receipt chains. The middle column binds the snapshot root object, file digest and repository fingerprint together; it is not the file digest.

| Fresh site UUID | Snapshot and repository SHA-256 | Independently reviewed restore receipt | Exit |
|---|---|---|---:|
| `b80333dc-a100-4e0f-86ff-eba7d7b8db24` | `c68c35e9aeec1425ef8b9899ebc2e4d100000c7fab5806583bedd5839f501485` | `0625bfeb0dc9d4dd7101462ffe4a7b4eec5fb3a08f2c1b5285d7f0ebb7342f41` | 0 |
| `9ef27498-1013-4cc5-adf8-e0a5c153ce25` | `e30bf6cc0142f4314f8a3e8191e4723614d20725977126b1293dfd483ff2d01c` | `4ada96f84d531b8f0bf37e213236b89d6e052bc081278f3095c05a291185a3dd` | 0 |

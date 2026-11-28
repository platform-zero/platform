# Cumulative native custody (wave 8)

See [wave 9](appliance-wave9.md) for the later closed qBittorrent addition and separate Notebook fixture. The encrypted custody proof below remains specific to wave 8.

Wave 8 preserves all wave-7 pins and adds `private-openbao` and `reference-kopia`. It has **14 daemons and one operator task**, not 15 continuously running services. A repository task is a signed selection, not the historical Kopia generation scheduler. No Timescale input or pin changes, no Worklane or archived Keykeeper, and no OIDC claim.

## Operator actions, not boot-time secrets

OpenBao starts a no-network production-mode TLS/Raft listener and can be admitted while sealed. The guest prepares a local CA, TLS server identity, and an empty private Raft directory; it does not initialize or unseal the service. An operator must initialize via verified local TLS, arrange off-guest custody of the shares, and unseal again after every daemon restart (including a deployment restart). Do not use a logged console for plaintext initialization output. Use a private operator session/channel, or configure native encryption of initial shares and bootstrap token for the designated custodians. Use the bootstrap root token only to set up scoped access, then revoke it. The proof uses disposable 2-of-3 shares and a scoped cubbyhole token; it is not a production quorum, a custodial-distribution procedure, a routed endpoint, or an OIDC issuer.

Kopia import and an empty owned repository directory are part of admission. A signed `kopia.task` is not a systemd unit and cannot satisfy a daemon dependency. In the guest, a local root operator invokes `/opt/p0/bin/p0-runtime kopia` as a one-shot fixed command. It verifies the current signed bundle and holds the site lock while doing repository work. It refuses a missing ownership record or a wrong/missing image cache; use appliance boot to reconcile the cache, not a data command. It accepts only these inputs:

| Command | Standard input and result |
|---|---|
| `kopia init` | 64 lower-case hex characters and a newline, then EOF. Refuses a nonempty repository. |
| `kopia snapshot` | Same credential line followed by 1 byte–1 MiB of input, then EOF. Prints the new native snapshot root object ID. |
| `kopia restore OBJECT_ID` | Same credential line, then EOF. Connects read-only, verifies the selected object's membership and all snapshot bytes, and outputs restored bytes only after a successful restore. |

Pass the credential from off-guest custody via a private input channel; do not put it in an argument, environment assignment, journal, or open terminal transcript. Keep the object ID and credential outside the age archive and use an explicit private destination for restore output. The runtime does not retain plaintext input, credentials or config on P0SITE; the task uses ephemeral `/run` scratch and a bounded no-network, non-root container. Repository walks are limited to 8,192 entries and 128 MiB at invocation. This is a bounded local fixture for single payload snapshots, not a default backup scheduler or full-volume/retention policy. An interrupted repository initialization is not retried implicitly.

## Repeat the focused proof

Use the pinned Debian base, public trust key and private local workspace described in [the seed guide](appliance-seed.md). For build and proof together require at least 136 GiB free (80 GiB reserve + 18 GiB build envelope + 38 GiB conservative proof envelope), or 118 GiB if the QCOW2 and bundle are already built. Use the matching wave-7 bundle as the correctly signed older update candidate:

```sh
umask 077
avail=$(df -B1 --output=avail "$out" | tail -1)
test "$avail" -ge $((136 * 1024 * 1024 * 1024)) || exit 1
./gradlew --offline --max-workers=2 :compiler:slice:check :runtime:check :compiler:slice:installDist :runtime:installDist
image/build-profile.sh image release/p0-appliance-wave8.json graph/appliance/p0-debian13-amd64 \
    "$oci" 8 "$signing_key" "$out/wave8" "$base_tar" "$base_sha256" "$public_key" "$epoch"
python3 image/test-appliance-custody-ovmf.py "$out/wave8/p0-debian13.qcow2" \
    "$out/wave8/bundle" "$wave7/bundle" "$public_key" "$out/proof"
```

The built wave-8 SquashFS is 2,215.34 MiB; its 2,383,020,032-byte QCOW2 fit the existing FAT32 layout without raising any package, archive or store limit. That run also gated idle swap occupancy. Current runners gate available memory, observed swap I/O and recent memory pressure; they log occupancy without using it as a veto. It boots one read-only all-in-one QCOW2 using a 4 GiB no-NIC VM, two vCPUs and a fresh 12 GiB ext4 P0SITE. It uses one native age archive to restore to a newly allocated distinct site, reusing the same release root. Two release-only boots establish normal admission; diagnostics separately exercise forged-signature and signed-sequence-rollback denial, scoped local Bao, and real Kopia init/snapshot/restore with wrong-password denial. Diagnostic credentials are passed via a private socket, never SMBIOS. The run does not repeat the wave-7 service-specific probes; they retain their original evidence. Only the run's own temporary disks and disposable custody are cleaned. Previous evidence stays untouched.

The integration run completed on manifest `cdee9aab7f7dc18cada8149f111bac52fcbd5efba0784b4c96ab26f9e6c3607c`, QCOW2 SHA-256 `f8961ef560fddc77c0dd654e89516cbd8215a51d78c6bb6fb21d2716a081e933`. The first release-only boot admitted in 204.9 seconds, and the distinct restored P0SITE reproduced both native witnesses. The original cold site hash was unchanged. The subsequent explicit cache/ownership refusal cases have focused runtime regression tests; they did not trigger a repeat of the full 12 GiB cold proof.

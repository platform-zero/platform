# `p0-postgres-timescale/r1` (new appliance product)

The gated appliance path was superseded. See [the closeout checkpoint](checkpoint.md) for actual worker evidence and carry-forward items.

This provider is **not** the canonical historical `postgres-timescale/r4` OCI. No historical graph, artifact, receipts or consumers were repinned. This product uses PostgreSQL 17.11 and **Apache-only** TimescaleDB 2.31.0. The shared library and SQL are compiled with telemetry disabled; Timescale License features, including the old smoke's continuous aggregate/policy expectations, are out of scope. Reuse is limited to the audited pg_config/CMake/preload/hypertable portions of the historical build. No compatibility or physical data adoption is implied.

| Stage | Status |
| --- | --- |
| Product definition, TLS/role and site-custody paths | Defined and unit-tested. The initializer's reviewed-image set is empty; the appliance runtime does not dispatch it. |
| Public input acquisition | Passed from a new empty directory, without the lab OCI cache or prior receipts. |
| OCI build / SQL smoke | Not run. No new output digest. |
| Two independent clean outputs compared | Not run. Offline verifier passed synthetic positive, mismatch and tampering cases. |
| Appliance VM and encrypted cold restore | Not run. Debian worker media booted, but no candidate build completed. |
| Signed appliance admission or dependent opt-in | None. |

## Immutable closure and licensing

- [`inputs.lock.json`](inputs.lock.json) lists exactly two official `linux/amd64` Docker Library manifests, their configs and ordered blob digests/sizes. The PostgreSQL base is the locked Debian bookworm PGDG 17.11 image, and the GCC 12.5.0 bookworm image is a complete build sysroot (compiler, assembler/linker, libc headers, make, TLS headers and utilities). No package resolver, unpinned APT index, or package install runs. The build stores its Debian package inventory and the lock in the output. It carries the original base's PostgreSQL and Debian license notices, plus Apache-2.0 and Timescale NOTICE for the Apache-only extension. GCC is build-only (GPL-3.0-or-later with GCC Runtime Library Exception where applicable); no build sysroot is copied into the final image.
- The public Timescale commit is `4fa2a7c6b579171a1a8966fd87a0d4189ebab43b`. Acquisition requires the exact codeload SHA-256 in the lock, not a floating tag. CMake 3.31.12 (BSD-3-Clause, with bundled components' notices) is only a build tool; its binary archive hash was matched to the [Kitware checksum list](https://cmake.org/files/v3.31/cmake-3.31.12-SHA-256.txt), whose SHA-256 was `159eb3b123ba8c8403a154c9d3389432276bf3bd21b274f0396fe17a6a7a7d9d`. This was checksum verification over HTTPS, not a claim of standalone PGP verification of Kitware.
- The PostgreSQL License server headers come from `postgresql-server-dev-17=17.11-1.pgdg12+2` in the [PGDG archive](https://apt-archive.postgresql.org/). The DEB SHA-256 matched the signed `bookworm-pgdg/17/binary-amd64/Packages.gz` (`4419ce6bc33bc419fcafd427deb4bd42e73f2b88a7e00494b7d816e1310db933`) in the 2026-11-27 10:00:31 UTC InRelease (`7ef8eed9d5697b22e3c438c3b16690616f9d3a97934c70fa1aa29eb1b1334ca3`, PGDG key `B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8`). Only the header subtree is extracted; the package's unrelated PGXS/LLVM dependencies and maintainer scripts are not installed. The build must prove that this header-only compile closure is sufficient before any digest is reviewed.
- The offline image assembler is version-checked Buildah 1.39.3 on a dedicated worker. Worker runtime/OS package bits are not part of the compiler/package closure above; record them for both builds. No claim of bit-reproducible output until compared.

## Rebuild and compare

From a reviewed checkout, run `python3 graph/components/p0-postgres-timescale/r1/acquire.py NEW_INPUT_DIRECTORY` with `skopeo` and `curl` on PATH. This uses anonymous public sources, verifies raw manifest/config/layers and their exact archive closure, and verifies the three non-OCI file hashes. `--verify` accepts a previously locked directory but is not needed for clean acquisition. The only public downloads are the lock entries and their OCI blobs; there is no reliance on the historical snapshot or lab cache.

[`worker-media.lock.json`](worker-media.lock.json) pins the dated Debian amd64 genericcloud image (SHA-512 from Debian Cloud's dated HTTPS `SHA512SUMS`, without a detached signature) and 84 package archives from Debian's signed trixie/main index. The package filenames, byte counts and hashes were checked against that index; the lock records the `InRelease` and `Packages` identities. No installed host package or lab disk is a worker input. Use `python3 graph/components/p0-postgres-timescale/r1/acquire-worker-media.py NEW_MEDIA_DIR` to reacquire by exact hash. Separately acquire the OCI build inputs using `acquire.py` above.

[`run-worker.py`](run-worker.py) launches one fresh disposable worker at a time. It checks the locked base and archives, uses fresh root overlay and firmware variables, and stages input as a read-only disk. Buildah runs inside the no-NIC VM, not on the host. Output travels through a separate disk after poweroff. For the automatic path:

```sh
R=graph/components/p0-postgres-timescale/r1
python3 "$R/run-worker.py" worker-a MEDIA/base.qcow2 MEDIA/debs OCI_INPUTS WORK_A
python3 "$R/run-worker.py" worker-b MEDIA/base.qcow2 MEDIA/debs OCI_INPUTS WORK_B \
  --stopped-worker-a-output WORK_A/candidate
python3 "$R/orchestrate.py" compare WORK_A/candidate WORK_B/candidate
```

The manual console path remains available, for an independently provisioned worker using the same protocol. On the supervising host:

```sh
R=graph/components/p0-postgres-timescale/r1
python3 "$R/orchestrate.py" issue worker-a PRIVATE_WORKSPACE/a.ticket
```

On worker A, using the just-issued ticket and verified private inputs:

```sh
bash graph/components/p0-postgres-timescale/r1/build-on-worker.sh \
  --dedicated-offline-worker a.ticket VERIFIED_INPUT_DIRECTORY NEW_OUTPUT_DIRECTORY
```

Stop A, retrieve its candidate directory, then issue B with `python3 "$R/orchestrate.py" issue worker-b PRIVATE_WORKSPACE/b.ticket --stopped-worker-a-output WORKER_A_OUTPUT`. Boot a separate clean disposable worker, never reuse A's writable state. Repeat the console build using `b.ticket`, stop B, and compare with `python3 "$R/orchestrate.py" compare WORKER_A_OUTPUT WORKER_B_OUTPUT`. Both issues check current memory pressure and swap I/O, at least 8 GiB available memory, and the 80+16 GiB disk gate. Occupied swap is telemetry, not a veto: it can persist after pressure ends. The 10-minute tickets are a console workflow guard, not signed authorization or proof that a VM was stopped. The worker independently checks that it is under QEMU/KVM and has only loopback, the ticket is fresh, and its build workspace meets the 80+13 GiB disk minimum. Budget the complete VM, media, retained outputs and staging before provisioning; the ticket check does not budget VM disks for an unspecified launcher. Acquisition separately requires 80+3 GiB.

Each worker uses private VFS storage, no registry during the build, no cache, at most two compiler jobs and a fixed epoch. The build is limited to 30 minutes. The offline verifier hashes the recipe/lock, context, witness log and archive, checks OCI descriptors and exact closure, and verifies uncompressed layer bytes against the config, including the locked PostgreSQL base diff IDs. It reports manifest/config/ordered layer differences even if only compression changed. Archive tar identity is reported separately. Worker environment receipts include boot ID, OS/package digests and assembler version; distinct receipts are **not attestation**. The operator must independently establish who ran the workers and how. Even an exact match prints `admitted: false`; differences require review, never a selection. No worker build or live-host container command was run in this tranche.

## Guest admission gate (not complete)

The Kotlin `P0PostgresR1` first-boot policy defines a single fixed fixture database and restricted writer/other principals. Bind this policy to a new exact reviewed OCI config ID before adding an appliance fragment. Stage initdb in site-owned state under an exclusive transaction; initialize offline on a private peer-only Unix socket, install the extension and create fixture roles/tables via stdin, stop cleanly, then publish the initialized state. Generate unique guest credentials and site CA/server PKI: DNS SAN `postgres-timescale`, no IP SAN, private key owned by the service, CA-only client mount, client credentials delivered only to the named client. Require `sslmode=verify-full` and SCRAM, no trust or remotely usable admin. Keep the database on a dedicated internal dependency segment with no ports published; preserve UID 999 unless reviewed image evidence requires a different fixed identity. Refuse incomplete/stale state rather than reseed. `P0PostgresR1Site` defines the staged initdb, TLS issuance, scoped passfiles, SCRAM verifiers and retained-site validation. Unit tests cover state and credential faults plus mount separation. The initializer refuses before any filesystem access or command for every image today; no production service or fragment dispatch exists. Positive layout test data is synthetic, not a PostgreSQL cluster or TLS proof.

In a fresh no-NIC QEMU guest, require verified server hostname and a non-admin write/read from an actual hypertable. Assert wrong role, wrong password, wrong TLS hostname and plaintext are independently denied and verify the writer cannot create arbitrary database objects/roles. Cold-stop, archive with the existing authenticated harness and restore to a distinct blank disk with no key/source/archive in the restored guest. Recheck TLS and data digests and the same role denials, and compare source/root immutability. Do not admit any dependent service until this passes. Forgejo, Planka, Keycloak, Synapse, MAS, Firefly III, Mastodon and SOGo projections will each need their own explicit dependency edge and distinct role/schema/migration scope, not a shared application administrator.

See [historical feature review](historical-features.md) for known incompatibilities and the eight audited dependency rows.

Private evidence from initial acquisition: `~/.local/state/p0-smoke/p0-pg-inputs.8HK8RTyz/clean-acquire.log`, `checks.log`, and `vm-preflight.log`. The refused check measured 130,946,097,152 bytes available (>96 GiB disk threshold), 62,018,876 KiB available memory, and zero recent memory pressure. Used swap was 604,268 KiB, 79,980 KiB above the existing 512 MiB idle limit. The supervision recheck (`supervision-preflight.log`) measured 130,945,175,552 bytes available, 62,001,664 KiB available memory, and 602,988 KiB idle swap, 78,700 KiB above the same limit. Those are historical refusals. Since `d4cabdf`, occupied swap is telemetry; present headroom, swap I/O and memory pressure are still admission signals.

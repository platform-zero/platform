# `p0-postgres-timescale/r1` (new appliance product)

The gated appliance path was superseded. See [the closeout checkpoint](checkpoint.md) for actual worker evidence and carry-forward items.

This provider is **not** the canonical historical `postgres-timescale/r4` OCI. No historical graph, artifact, receipts or consumers were repinned. This product uses PostgreSQL 17.11 and **Apache-only** TimescaleDB 2.31.0. The shared library and SQL are compiled with telemetry disabled; Timescale License features, including the old smoke's continuous aggregate/policy expectations, are out of scope. Reuse is limited to the audited pg_config/CMake/preload/hypertable portions of the historical build. No compatibility or physical data adoption is implied.

| Stage | Status |
| --- | --- |
| Product definition, TLS/role and site-custody paths | Defined in source. The appliance runtime does not dispatch this initializer; the current code has not been run. |
| Public input acquisition | Passed from a new empty directory, without the lab OCI cache or prior receipts. |
| OCI build / SQL smoke | Worker builds were attempted. No candidate OCI or SQL result was produced. |
| Two independent clean outputs compared | Not run. Offline verifier passed synthetic positive, mismatch and tampering cases. |
| Appliance VM and encrypted cold restore | Not run. Debian worker media booted, but no candidate build completed. |
| Appliance selection or dependent migrations | None demonstrated. |

## Build on the disposable worker

The recorded OCI and Debian media sources are in [`inputs.lock.json`](inputs.lock.json) and [`worker-media.lock.json`](worker-media.lock.json). The original acquisition and compatibility evidence is in [the checkpoint](checkpoint.md). The recipe still builds the Apache edition against PostgreSQL 17; it uses the supplied PostgreSQL/GCC OCI archives, Timescale source, CMake archive and server-dev headers.

```sh
R=graph/components/p0-postgres-timescale/r1
python3 "$R/acquire.py" NEW_INPUT_DIRECTORY
python3 "$R/acquire-worker-media.py" NEW_MEDIA_DIRECTORY
python3 "$R/run-worker.py" worker-a NEW_MEDIA_DIRECTORY/base.qcow2 NEW_MEDIA_DIRECTORY/debs NEW_INPUT_DIRECTORY NEW_WORK_DIRECTORY
```

The worker label is recorded in the output. `run-worker.py` uses a fresh QEMU root overlay and firmware variables, stages the package index and build inputs on a read-only disk, and runs Buildah in the no-NIC VM. The guest publishes `candidate.tar` on the output disk only after the build and tar write succeed. After QEMU exits, the host retrieves `candidate/postgres-timescale.oci` from it. Serial output, logs, checksums and inspection sidecars are diagnostic; they are not required to retrieve the image. The fixed disk sizes are worker media geometry; there is no host headroom test. The existing manual console build takes `build-on-worker.sh WORKER_LABEL INPUT_DIRECTORY NEW_OUTPUT_DIRECTORY`.

`smoke.sh` remains a standalone PostgreSQL/Timescale SQL test. `acquire.py --verify`, `compare.py record`, and `orchestrate.py compare` remain standalone checks for locked-input evidence, not acquisition or build prerequisites. No worker output is qualified or admitted by these tools.

## Recorded inputs and licensing

- [`inputs.lock.json`](inputs.lock.json) lists exactly two official `linux/amd64` Docker Library manifests, their configs and ordered blob digests/sizes. The PostgreSQL base is the locked Debian bookworm PGDG 17.11 image, and the GCC 12.5.0 bookworm image is a complete build sysroot (compiler, assembler/linker, libc headers, make, TLS headers and utilities). No package resolver, unpinned APT index, or package install runs. The recorded recipe originally stored its Debian package inventory and the lock in the output. It carries the original base's PostgreSQL and Debian license notices, plus Apache-2.0 and Timescale NOTICE for the Apache-only extension. GCC is build-only (GPL-3.0-or-later with GCC Runtime Library Exception where applicable); no build sysroot is copied into the final image.
- The public Timescale commit is `4fa2a7c6b579171a1a8966fd87a0d4189ebab43b`. The historical acquisition checked the exact codeload SHA-256 in the lock. CMake 3.31.12 (BSD-3-Clause, with bundled components' notices) is only a build tool; its binary archive hash was matched to the [Kitware checksum list](https://cmake.org/files/v3.31/cmake-3.31.12-SHA-256.txt), whose SHA-256 was `159eb3b123ba8c8403a154c9d3389432276bf3bd21b274f0396fe17a6a7a7d9d`. This was checksum verification over HTTPS, not a claim of standalone PGP verification of Kitware.
- The PostgreSQL License server headers come from `postgresql-server-dev-17=17.11-1.pgdg12+2` in the [PGDG archive](https://apt-archive.postgresql.org/). The DEB SHA-256 matched the signed `bookworm-pgdg/17/binary-amd64/Packages.gz` (`4419ce6bc33bc419fcafd427deb4bd42e73f2b88a7e00494b7d816e1310db933`) in the 2026-11-27 10:00:31 UTC InRelease (`7ef8eed9d5697b22e3c438c3b16690616f9d3a97934c70fa1aa29eb1b1334ca3`, PGDG key `B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8`). Only the header subtree is extracted; the package's unrelated PGXS/LLVM dependencies and maintainer scripts are not installed.

## Guest initializer (not wired into an appliance selection)

The Kotlin `P0PostgresR1` first-boot policy defines a single fixed fixture database and restricted writer/other principals. The standalone initializer uses the supplied image config ID for the Podman bootstrap. Stage initdb in site-owned state under an exclusive transaction; initialize offline on a private peer-only Unix socket, install the extension and create fixture roles/tables via stdin, stop cleanly, then publish the initialized state. Generate unique guest credentials and site CA/server PKI: DNS SAN `postgres-timescale`, no IP SAN, private key owned by the service, CA-only client mount, client credentials delivered only to the named client. Require `sslmode=verify-full` and SCRAM, no trust or remotely usable admin. Keep the database on a dedicated internal dependency segment with no ports published; preserve UID 999 unless reviewed image evidence requires a different fixed identity. Refuse incomplete/stale state rather than reseed. `P0PostgresR1Site` defines the staged initdb, TLS issuance, scoped passfiles, SCRAM verifiers and retained-site validation. Unit tests cover state and credential faults plus mount separation. There is no appliance fragment or runtime dispatch for this provider yet. Positive layout test data is synthetic, not a PostgreSQL cluster or TLS proof.

The optional no-NIC QEMU diagnostic checks the verified server hostname and a non-admin write/read from an actual hypertable. It should assert wrong role, wrong password, wrong TLS hostname and plaintext are independently denied and verify the writer cannot create arbitrary database objects/roles. Cold-stop, archive with the existing authenticated harness and restore to a distinct blank disk with no key/source/archive in the restored guest. Recheck TLS and data digests and the same role denials, and compare source/root immutability. These are functional and recovery diagnostics, not prerequisites for building, booting, or selecting the provider. Forgejo, Planka, Keycloak, Synapse, MAS, Firefly III, Mastodon and SOGo projections will each need their own explicit dependency edge and distinct role/schema/migration scope, not a shared application administrator.

See [historical feature review](historical-features.md) for known incompatibilities and the eight audited dependency rows.

Private evidence from initial acquisition: `~/.local/state/p0-smoke/p0-pg-inputs.8HK8RTyz/clean-acquire.log`, `checks.log`, and `vm-preflight.log`. The refused check measured 130,946,097,152 bytes available (>96 GiB disk threshold), 62,018,876 KiB available memory, and zero recent memory pressure. Used swap was 604,268 KiB, 79,980 KiB above the existing 512 MiB idle limit. The supervision recheck (`supervision-preflight.log`) measured 130,945,175,552 bytes available, 62,001,664 KiB available memory, and 602,988 KiB idle swap, 78,700 KiB above the same limit. Those are historical refusals. At `d4cabdf`, occupied swap became telemetry; the remaining host measurements were still admission signals at the time of the checkpoint.

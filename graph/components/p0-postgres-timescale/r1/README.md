# `p0-postgres-timescale/r1` (new appliance product)

This provider is **not** the canonical historical `postgres-timescale/r4` OCI. No historical graph, artifact, receipts or consumers were repinned. This product uses PostgreSQL 17.11 and **Apache-only** TimescaleDB 2.31.0. The shared library and SQL are compiled with telemetry disabled; Timescale License features, including the old smoke's continuous aggregate/policy expectations, are out of scope. Reuse is limited to the audited pg_config/CMake/preload/hypertable portions of the historical build. No compatibility or physical data adoption is implied.

| Stage | Status |
| --- | --- |
| Product definition and fixed TLS/role SQL contract | Defined. Kotlin policy unit tests passed. Not dispatched by the appliance runtime. |
| Public input acquisition | Passed from a new empty directory, without the lab OCI cache or prior receipts. |
| OCI build / SQL smoke | Not run. No new output digest. |
| Two independent clean outputs compared | Not run. |
| Appliance VM and encrypted cold restore | Not run; existing VM memory preflight refused. |
| Signed appliance admission or dependent opt-in | None. |

## Immutable closure and licensing

- [`inputs.lock.json`](inputs.lock.json) lists exactly two official `linux/amd64` Docker Library manifests, their configs and ordered blob digests/sizes. The PostgreSQL base is the locked Debian bookworm PGDG 17.11 image, and the GCC 12.5.0 bookworm image is a complete build sysroot (compiler, assembler/linker, libc headers, make, TLS headers and utilities). No package resolver, unpinned APT index, or package install runs. The build stores its Debian package inventory and the lock in the output. It carries the original base's PostgreSQL and Debian license notices, plus Apache-2.0 and Timescale NOTICE for the Apache-only extension. GCC is build-only (GPL-3.0-or-later with GCC Runtime Library Exception where applicable); no build sysroot is copied into the final image.
- The public Timescale commit is `4fa2a7c6b579171a1a8966fd87a0d4189ebab43b`. Acquisition requires the exact codeload SHA-256 in the lock, not a floating tag. CMake 3.31.12 (BSD-3-Clause, with bundled components' notices) is only a build tool; its binary archive hash was matched to the [Kitware checksum list](https://cmake.org/files/v3.31/cmake-3.31.12-SHA-256.txt), whose SHA-256 was `159eb3b123ba8c8403a154c9d3389432276bf3bd21b274f0396fe17a6a7a7d9d`. This was checksum verification over HTTPS, not a claim of standalone PGP verification of Kitware.
- The PostgreSQL License server headers come from `postgresql-server-dev-17=17.11-1.pgdg12+2` in the [PGDG archive](https://apt-archive.postgresql.org/). The DEB SHA-256 matched the signed `bookworm-pgdg/17/binary-amd64/Packages.gz` (`4419ce6bc33bc419fcafd427deb4bd42e73f2b88a7e00494b7d816e1310db933`) in the 2026-11-27 10:00:31 UTC InRelease (`7ef8eed9d5697b22e3c438c3b16690616f9d3a97934c70fa1aa29eb1b1334ca3`, PGDG key `B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8`). Only the header subtree is extracted; the package's unrelated PGXS/LLVM dependencies and maintainer scripts are not installed. The build must prove that this header-only compile closure is sufficient before any digest is reviewed.
- The offline image assembler is version-checked Buildah 1.39.3 on a dedicated worker. Worker runtime/OS package bits are not part of the compiler/package closure above; record them for both builds. No claim of bit-reproducible output until compared.

## Rebuild and compare

From a reviewed checkout, run `python3 graph/components/p0-postgres-timescale/r1/acquire.py NEW_INPUT_DIRECTORY` with `skopeo` and `curl` on PATH. This uses anonymous public sources, verifies raw manifest/config/layers and their exact archive closure, and verifies the three non-OCI file hashes. `--verify` accepts a previously locked directory but is not needed for clean acquisition. The only public downloads are the lock entries and their OCI blobs; there is no reliance on the historical snapshot or lab cache.

On **two independent, disposable offline amd64 build workers** (not the appliance guest or live host), use:

```sh
bash graph/components/p0-postgres-timescale/r1/build-on-worker.sh \
  --dedicated-offline-worker VERIFIED_INPUT_DIRECTORY NEW_OUTPUT_DIRECTORY
```

Reserve 80 GiB plus 3 GiB for acquisition; the conservative separate worker envelope is 80 GiB plus 13 GiB, after verified inputs have been staged. Use private workspaces, no credentials or shared mounts, and no NIC. The script uses private VFS storage, no pull during build, no cache, parallelism bounded to two compiler jobs, and a fixed image epoch. Compare `manifest.digest`, raw `manifest.json`, config digest and ordered layer digests; archive tar metadata is reported separately via SHA256SUMS. If they differ, record exact config/layer/file differences and do not create a selection based on either result without review. No local Buildah or Podman build was performed on the live host.

## Guest admission gate (not complete)

The Kotlin `P0PostgresR1` first-boot policy defines a single fixed fixture database and restricted writer/other principals. Bind this policy to a new exact reviewed OCI config ID before adding an appliance fragment. Stage initdb in site-owned state under an exclusive transaction; initialize offline on a private peer-only Unix socket, install the extension and create fixture roles/tables via stdin, stop cleanly, then publish the initialized state. Generate unique guest credentials and site CA/server PKI: DNS SAN `postgres-timescale`, no IP SAN, private key owned by the service, CA-only client mount, client credentials delivered only to the named client. Require `sslmode=verify-full` and SCRAM, no trust or remotely usable admin. Keep the database on a dedicated internal dependency segment with no ports published; preserve UID 999 unless reviewed image evidence requires a different fixed identity. Refuse incomplete/stale state rather than reseed. The current code defines policy only; it does not generate the site CA, create a cluster, or declare a runnable service.

In a fresh no-NIC QEMU guest, require verified server hostname and a non-admin write/read from an actual hypertable. Assert wrong role, wrong password, wrong TLS hostname and plaintext are independently denied and verify the writer cannot create arbitrary database objects/roles. Cold-stop, archive with the existing authenticated harness and restore to a distinct blank disk with no key/source/archive in the restored guest. Recheck TLS and data digests and the same role denials, and compare source/root immutability. Do not admit any dependent service until this passes. Forgejo, Planka, Keycloak, Synapse, MAS, Firefly III, Mastodon and SOGo projections will each need their own explicit dependency edge and distinct role/schema/migration scope, not a shared application administrator.

Private evidence from this tranche: `~/.local/state/p0-smoke/p0-pg-inputs.8HK8RTyz/clean-acquire.log`, `checks.log`, and `vm-preflight.log`. The refused check measured 130,946,097,152 bytes available (>96 GiB disk threshold), 62,018,876 KiB available memory, and zero recent memory pressure. Used swap was 604,268 KiB, 79,980 KiB above the existing 512 MiB idle limit. No limit was raised and no VM was started for this product.

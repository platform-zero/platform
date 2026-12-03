# `p0-postgres-timescale/r1` (new appliance product)

This directory builds the replacement OCI for the canonical VM smoke inventory. It does not select an appliance or alter any graph/profile. See [the checkpoint](checkpoint.md) for the earlier worker failures and subsequent evidence.

This provider is **not** the canonical historical `postgres-timescale/r4` OCI. No historical graph, artifact, receipts or consumers were repinned. This product uses PostgreSQL 17.11 and **Apache-only** TimescaleDB 2.31.0. The shared library and SQL are compiled with telemetry disabled; Timescale License features, including the old smoke's continuous aggregate/policy expectations, are out of scope. Reuse is limited to the audited pg_config/CMake/preload/hypertable portions of the historical build. No compatibility or physical data adoption is implied.

| Stage | Status |
| --- | --- |
| TLS/role and site custody | Not supplied by this OCI. No replacement initializer is wired into the canonical VM. |
| Public inputs | Both retained upstream OCI closures, source/tool/header hashes, and Debian worker media verified. The new worker-only `netavark` DEB matched the same Debian package index. |
| OCI build / SQL and logical restore | Passed in a fresh no-NIC Debian worker. The exact exported archive was re-imported for the SQL/restore test, verified off-guest, and published atomically without overwrite. |
| Two independent clean outputs compared | Not run. Offline verifier passed synthetic positive, mismatch and tampering cases. |
| Canonical VM TLS and encrypted P0SITE cold restore | Not run. The worker's synthetic logical restore is separate. |
| Appliance admission or dependent migrations | None demonstrated. |

Replacement OCI manifest: `sha256:e18ae8e6edaef7b80ce5db23b672199fc0b23a7854a48098165e71b65a8ee620`. Archive SHA-256: `f1913545d86f125f0574740e9c95d84bd20e625d6169d190bf0886147b64f89a`.

## Build on the disposable worker

The recorded OCI and Debian media sources are in [`inputs.lock.json`](inputs.lock.json) and [`worker-media.lock.json`](worker-media.lock.json). The original acquisition and compatibility evidence is in [the checkpoint](checkpoint.md). The recipe still builds the Apache edition against PostgreSQL 17; it uses the supplied PostgreSQL/GCC OCI archives, Timescale source, CMake archive and server-dev headers.

```sh
R=graph/components/p0-postgres-timescale/r1
python3 "$R/acquire.py" NEW_INPUT_DIRECTORY
python3 "$R/acquire-worker-media.py" NEW_MEDIA_DIRECTORY
python3 "$R/run-worker.py" worker-a NEW_MEDIA_DIRECTORY/base.qcow2 NEW_MEDIA_DIRECTORY/debs NEW_INPUT_DIRECTORY NEW_WORK_DIRECTORY
```

The worker verifies the locked media, packages and public build inputs; no private site or old application media is attached. `run-worker.py` boots a fresh QEMU overlay with fresh firmware variables, read-only inputs and no NIC. Buildah exports the image and re-imports the exact archive into a separate store for `smoke.sh`. The guest writes the candidate tar only after that test passes. After poweroff the host retrieves the archive and the worker log from the output disk. On an already provisioned disposable Debian builder, the direct path needs neither the QEMU wrapper nor a prior worker approval:

```sh
python3 "$R/acquire.py" --verify "$inputs"
bash "$R/build-on-worker.sh" local "$inputs" "$new_output_directory"
```

This uses private Buildah stores and the same Containerfile and SQL smoke test as the VM worker. `local` is a log label, not a release identity. The resulting `postgres-timescale.oci` does not depend on comparing two workers. Do not run the recipe against a shared deployment's container store.

`smoke.sh` starts PostgreSQL twice as UID 999 over private peer-authenticated Unix sockets, with TCP disabled. It checks the Apache build and its absent continuous aggregate/retention functions, writes and reads a hypertable as a scoped role, checks authorization failures, and uses `pg_dump`/`pg_restore` plus the Timescale restore helpers to restore into a freshly initialized cluster. It compares the rows and checks access and writes again. This is a synthetic logical-restore witness, not TLS, encrypted P0SITE cold recovery or historical-cluster adoption.

```sh
python3 "$R/compare.py" record WORK_DIRECTORY/candidate WORKER_LABEL
python3 "$R/compare.py" publish WORK_DIRECTORY/candidate WORKER_LABEL OCI_DIRECTORY
```

`record` verifies OCI descriptor closure, layer content and locked PostgreSQL base diff IDs. `publish` requires the passing SQL/restore log for that archive SHA-256, then links the completed archive into the same-filesystem OCI directory atomically, refusing overwrite. `orchestrate.py compare` checks results from distinct worker boots without declaring qualification. None of these tools admits a product or changes any graph pin.

## Recorded inputs and licensing

- [`inputs.lock.json`](inputs.lock.json) lists exactly two official `linux/amd64` Docker Library manifests, their configs and ordered blob digests/sizes. The PostgreSQL base is the locked Debian bookworm PGDG 17.11 image, and the GCC 12.5.0 bookworm image is a complete build sysroot (compiler, assembler/linker, libc headers, make, TLS headers and utilities). No package resolver, unpinned APT index, or package install runs. The recorded recipe originally stored its Debian package inventory and the lock in the output. It carries the original base's PostgreSQL and Debian license notices, plus Apache-2.0 and Timescale NOTICE for the Apache-only extension. GCC is build-only (GPL-3.0-or-later with GCC Runtime Library Exception where applicable); no build sysroot is copied into the final image.
- The public Timescale commit is `4fa2a7c6b579171a1a8966fd87a0d4189ebab43b`. The historical acquisition checked the exact codeload SHA-256 in the lock. CMake 3.31.12 (BSD-3-Clause, with bundled components' notices) is only a build tool; its binary archive hash was matched to the [Kitware checksum list](https://cmake.org/files/v3.31/cmake-3.31.12-SHA-256.txt), whose SHA-256 was `159eb3b123ba8c8403a154c9d3389432276bf3bd21b274f0396fe17a6a7a7d9d`. This was checksum verification over HTTPS, not a claim of standalone PGP verification of Kitware.
- The PostgreSQL License server headers come from `postgresql-server-dev-17=17.11-1.pgdg12+2` in the [PGDG archive](https://apt-archive.postgresql.org/). The DEB SHA-256 matched the signed `bookworm-pgdg/17/binary-amd64/Packages.gz` (`4419ce6bc33bc419fcafd427deb4bd42e73f2b88a7e00494b7d816e1310db933`) in the 2026-11-27 10:00:31 UTC InRelease (`7ef8eed9d5697b22e3c438c3b16690616f9d3a97934c70fa1aa29eb1b1334ca3`, PGDG key `B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8`). Only the header subtree is extracted; the package's unrelated PGXS/LLVM dependencies and maintainer scripts are not installed.

## Canonical VM integration (not exercised here)

The old `P0PostgresR1` initializer and its fixture tests belonged to the superseded appliance runtime, not this recipe or the current canonical VM. Keep real credentials and TLS files on the site disk. The worker uses fresh, peer-only test clusters and does not exercise the canonical VM's TLS hostname checks, SCRAM, recovery of a stopped encrypted site disk, or downstream migrations. Those require a separate run on a fresh canonical VM and site, not on historical or private media. Review any consumer's native migrations and actual feature use before adopting this replacement.

See [historical feature review](historical-features.md) for known incompatibilities and the eight audited dependency rows.

Private evidence from initial acquisition: `~/.local/state/p0-smoke/p0-pg-inputs.8HK8RTyz/clean-acquire.log`, `checks.log`, and `vm-preflight.log`. The refused check measured 130,946,097,152 bytes available (>96 GiB disk threshold), 62,018,876 KiB available memory, and zero recent memory pressure. Used swap was 604,268 KiB, 79,980 KiB above the existing 512 MiB idle limit. The supervision recheck (`supervision-preflight.log`) measured 130,945,175,552 bytes available, 62,001,664 KiB available memory, and 602,988 KiB idle swap, 78,700 KiB above the same limit. Those are historical refusals. At `d4cabdf`, occupied swap became telemetry; the remaining host measurements were still admission signals at the time of the checkpoint.

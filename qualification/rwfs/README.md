# Writable Services CA development checkpoint

This is a **source checkpoint**, not a qualified image, a runnable deployment or a set of passing receipts. The product code is in `image/`, `qualification/journey_core/`, `qualification/journeys/`, `qualification/full_stack/`, and `workplace/`. Use the [VM guide](../../image/README.md) and [CA guide](../../docs/continuous-assurance.md) for supported interfaces. The host-side development experiments here are not part of the shipped runner.

## Verify the source

From the repository root, using Python 3.13, Bash and GNU patch:

```sh
python3 -IB qualification/rwfs/verify.py --with-runner
```

This checks the source inventory, syntax, the integrated SSO runner digest (541 inputs at batch 65), and the separately bound development OpenBao fixture. It reconstructs that fixture in a temporary directory. It does not execute a template, access operator state or start a VM. After the product evolves, omit `--with-runner` to check the templates alone, or check out this revision to reproduce the runner comparison.

## What is preserved

`checkpoint/` contains source templates, not private work directories. The names reflect the dependencies between the original experiments; a numbered directory is **not** a version recommendation or an instruction to resume a run.

- `regression65all/`: the fail-forward supervisor (`chain`), scope and input binding, fresh client observer, combined database/OpenBao cold recovery, independent Workplace restoration, commissioned Caddy reload, negative controls and final assessment. Each lane gets its own stopped OS copy. Ordinary functional failure can be recorded without blocking the next independent lane. Missing shutdown or integrity evidence still stops execution. A provider-only or incomplete run cannot emit a full report.
- `devloop/`, `reuse/`, `playback32/`: writable overlay lifecycle, application selection, isolated manual journeys, preconditions, evidence and stopped-disk checks. The two `warm*/` files are source fragments consumed by the generators, not guest transcripts. `inventory.py` describes cumulative development evidence, never a single integrated score.
- `review120/`, `stage33`, `phone33/`, `social31/`, `book/`: source freezing, reconstruction and public-file update auditing. The batch 65 comparison was against installed generation 63, not 64. Generation 64 was staged on independent copies only. The historical templates include write paths; do not apply them to a baseline or a live disk.
- `bao64/`, `edge64/`: controlled cold-recovery and scoped edge launch/observer sources, including original permissions and isolation checks. `cold-fixture.patch` is the development-only change to the initialization response wait, not a retry or a change to threshold verification.

The 43 IDs consist of 32 applications and 11 providers. The coordinated development scopes are **36 + 4 + 2 + 1**. A gateway observed twice contributes one ID. The client lane reached 36/36 in run123; the subsequent recovery did not complete. Individual passes across different sites do not imply an integrated 43/43 or clean-install acceptance. The later fail-forward supervisor is separate from that run.

## Boundaries and reconstruction

`.in` files are intentionally inert. `index.json` records SHA-256 of each template and of its original source before substitution. The transformations below are literal text substitutions, not shell interpolation. A local reconstruction must reproduce the original source digests before relying on embedded cross-file pins. A different lab requires a new review of bindings, paths, source transforms, capacity and authority. Do not bypass checks to make older pins match.

| Template fields | External inputs, not stored here |
| --- | --- |
| `@CA_WORK@`, `@TOOLCHAIN_ENV@`, `@EXCLUSIVE_LOCK@` | Private workspace, toolchain environment file and shared exclusive lock path |
| `@PRIMARY@`, `@BASELINE@` | Protected writable installation and distinct stopped returning source directories |
| `@OS_VOLUME@`, `@SITE_SSD@`, `@ARCHIVE_VOLUME@` | Independent mounted volumes for OS scratch, fresh sites and archives |
| `@MEDIA_INPUTS@`, `@MEDIA_SUBDIR@` | Absolute input directory and its name under the archive volume |
| `@ANDROID_PIN@`, `@WORKPLACE_PIN@` | Independently retained medium pin files |
| `@OCI_STORE@`, `@STORE_DEV@`, `@STORE_INO@` | Private directory for public client archives and its observed device and inode |

Other `@…@` markers belong to the original guest-observer generators. The patch reconstructs `regression65all/cold-fixture.py` from `image/tests/assurance-bao.py`. The checked-in templates retain historical generation references, digest checks and code generation; they are not a portable launcher. No host paths, permissions or keys should be inferred from a previous result. A checkout alone does not reproduce private commissioned state.

Keep disks, credentials, shares, custody claims, original intent, failed-attempt evidence, certificates, grants, local policy decisions, logs and build artifacts out of Git. Retention for registered standalone templates does **not** automatically cover these development workspaces. Do not prune a disk based on a run number or an apparent lack of use.

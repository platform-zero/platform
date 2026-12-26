# Writable Services CA development checkpoint

This is a **source checkpoint**, not a qualified image, a runnable deployment or a set of passing receipts. The product code is in `image/`, `qualification/journey_core/`, `qualification/journeys/`, `qualification/full_stack/`, and `workplace/`. Use the [VM guide](../../image/README.md) and [CA guide](../../docs/continuous-assurance.md) for supported interfaces. The host-side development experiments here are not part of the shipped runner.

## Verify the source

From the repository root, using Python 3.13, Bash and GNU patch:

```sh
python3 -IB qualification/rwfs/verify.py --with-port
```

This checks the templates, the **ported** runner digest, the exact OpenBao fixture used in the VM, and that reversing the 23 changed and 12 added inputs in `port.json` recovers the original 541-input batch 65 runner digest. It does not execute a template, read operator state or start a VM. Use no options for template checks alone. `--with-runner` still requires the original, unmodified product tree (revision `8c08b79`); it reconstructs the cold fixture there using the historical patch. The port has a different runner digest and cannot inherit the VM result.

## What passed, and what changed

Run126 completed one coordinated **43/43** on writable development copies of the existing Services OS. The four lane receipts shared one contract and nonce. The final report SHA-256 was `09d16a6aa8154b764cfd598e03b03b88c2d75ec61229f83e8164a5d15be12ab5`. This identifies the private report; it is not proof on its own. No new release image was built.

| Lane | Comparison | Port decision |
| --- | --- | --- |
| Clients (36) | Run123 passed this lane, run124 failed three Android cases, run126 passed all 32 apps and four providers. All three used 10 Services vCPUs, the same Android medium and runner. The only client launcher change since 123 recorded shutdown. | Ten vCPUs for integrated clients. The later Android safeguards are new, not the cause of the historical pass. No retries or relaxed assertions. |
| Cold Services (4) | Run123 lost the initialization response. Run125 used SSD and the longer response wait but timed out **before** initialization. Run126 additionally used 10 instead of 6 vCPUs and logged four allowlisted unit states. Initial and restored database and OpenBao witnesses matched on different boots. | Keep a single `PUT sys/init` with a 90-second socket read timeout after sending. Connect, TLS and other operations keep the 12-second socket timeout. The logs do not establish that the successful response took more than 12 seconds. |
| Workplace (2) | Run125 stopped at `create`. Run126 moved Workplace and its recovery files off the shared HDD onto independent SSD; Services stayed on its own volume. Both the parked device and restored decryption were witnessed. | Port independent placement without changing application timeouts, permissions or device checks. One successful comparison does not prove the disk caused the failure. |
| Edge (1) | Same scoped launcher in 125 and 126, both passed. | Preserve Caddy's actual dependencies and reload witness; replace the experimental stopped-disk unit selection with disposable boot credentials. |

A separate local TLS control delayed the response for 14 seconds. The old fixture timed out and the port read the response; both sent exactly one request. That isolates the read-timeout behavior, not the cause of the historical VM failure. No post-request recovery action or retry was added.

The three changed host templates (`common.py`, `recovery.py`, `sibling.py`) preserve the run126 versions under the existing `regression65all/` inventory names. They are historical inputs, not the supported CLI.

## Using the port

- `image/test-assurance-ovmf.py` uses 10 Services vCPUs for integrated clients and OpenSearch. `--rwfs-profile` additionally requires SSD scratch for standalone `--journey integrated` or `--journey provider.opensearch`. For OpenSearch, supply the existing `--cold-scratch` on another device, `--restore-store` and `--disruptive`. The profile is rejected for clean series. It does not turn a scoped restore into the combined four-provider cut.
- `image/test-sibling-ovmf.py --workplace-ssd /absolute/path` is restricted to `--matrix-restore PRIVATE_STORE --disruptive`. Keep the owner-only store outside both scratch trees. Services retains its original 178 GiB admission. The separate SSD needs 110 GiB (three 32 GiB P0WORK allocations plus margin). The launcher checks Linux block devices, not just different pathnames. Use independently verified physical volumes.
- Both are opt-in placement choices on the existing test interfaces. They do not authorize a run, create a release, or submit a coordinated result. Use independently verified pins for the artifacts under test. Do not relabel the original image with the port's runner digest.

### Optional P0IMAGES experiment (not a qualified backend)

For a matching, instrumented Services template, `--image-store /absolute/path/to/images.raw` on the campaign CLI selects the same reviewed read-only store on the client boot and both cold-provider boots. Keep the option identical between plan and exercise. Supply a private sibling `images.json` (same stem) with the canonical `pilot-ext4-v1` builder receipt: `format`, `template`, `guest`, `table`, `ids`, `sha256`. Verify the plan's `inputs.image_store` and `inputs.image_receipt` against independently trusted builder pins, along with the template, image table and runner. The receipt is not self-authenticating. Every Quadlet image must be present and pinned to `Pull=never`. The guest checks the exact table digest before selecting the external store. The development cold cut binds the same volume, table and receipt and is checked separately during replay. A label or an image config ID alone is not a trust decision. Use only a published, offline, clean ext4 disk labeled `P0IMAGES`, owner-only mode 0400, with a dedicated compatible rootful overlay store at `/store`. Never pass a live host graph, a writable mount or a path to a registry. Keep the original generation available with every recovery cut that depends on it.

The VM attaches the disk as read-only raw virtio (`p0-images`). The boot-only `block-v1` setting requires that disk and validates all required image IDs through an empty probe graph before provisioning site inputs. A boot-local bind of the Podman configuration adds the immutable store without moving writable layers off P0SITE. No archive import fallback is allowed in this mode. The separate CA client, sibling baseline, Workplace and domain edge are not migrated by this experiment. Omitting the option retains the embedded-archive route. These modes need separate deployment and recovery evidence. The pilot does not implement general-purpose generation updates, retention or a hosted registry.

### Coordinated development (not acceptance)

`image/assurance_campaign.py` is the host coordinator for compatible, independently pinned standalone Services, commissioned-domain and Workplace templates. It does **not** patch old guests or promote the historical result. The private and domain images must already contain this runner and the respective projected assurance plans. Never use a historical installed site as the target of a fresh lane. Use a dedicated stopped, initialized private `site.raw` with only the two original metrics bindings as the read-only backing for the Matrix lane.

Plan without starting a VM, as a non-root operator with the saved commissioning acknowledgement:

```sh
python3 -IB image/assurance_campaign.py --plan \
  --services "$SERVICES" --domain "$DOMAIN" --workplace "$WORKPLACE" \
  --bundle "$PRIVATE_BUNDLE" --domain-bundle "$DOMAIN_BUNDLE" \
  --baseline "$RETURNING_SITE" --policy "$DISPOSABLE_POLICY" --android "$ANDROID" \
  --chain "$PUBLIC_FULLCHAIN" --crl "$ISSUER_DER" \
  --ssd "$SERVICES_POOL" --workplace-ssd "$WORKPLACE_POOL" --archive "$ARCHIVE_POOL" \
  --recovery-ssd "$RECOVERY_SOURCE_POOL" \
  --store "$SITE_CUSTODY" --work-store "$WORK_CUSTODY" --lock "$LOCK" --output "$ARCHIVE_POOL/$NEW_RUN"
```

All paths are absolute and canonical. Use four short, non-overlapping 0700 pools on two independent SATA SSDs. Services and archive/output share the primary filesystem (`/mnt/stack`); Workplace and the original cold source share the secondary (`/mnt/lab_debian`). The Services baseline must be on the primary and every VM input on one of these SSDs. No HDD or NVMe fallback. The original recovery disk remains physically separate from the encrypted archive and restored disk. Services and Workplace remain on different devices during the sibling test.

Preflight checks the largest per-phase minimum on each filesystem and rechecks immediately before each lane using current free space. Clients, sibling Services and edge require 178 GiB each; recovery needs 338 GiB primary (two 160 GiB copies plus 18 GiB margin) and 178 GiB secondary. Sibling Workplace needs 110 GiB secondary. This is not a reservation or a whole-run guarantee: stopped artifacts still consume space. Do not estimate savings from compression, sparse files or future cleanup. Keep templates, the baseline, and two separate owner-only custody directories outside them. Use the existing shared 0600 storage lock. Do not create external dependencies on any disposable file. Keep these pools exclusive to the coordinator and its retention tool. Supply a **public** chain snapshot and current DER CRL, never a DNS token or private key path. Only the isolated leaf channel receives the matching managed certificate and key. There is no DNS update, issuance or external network.

Independently review the printed hashes, machine bindings, scope, destructive permissions and storage policy. Only with explicit authorization replace `--plan` by `--authorize-development REVIEWED_PLAN_SHA256` with identical inputs. A new output directory and a new nonce are mandatory; do not resume or pool lanes. Successful client disks stay on the primary, with their original identities verified. No relocation or duplicate copy is made. `--retire-failed-clients` must be included at **both** planning and execution to permit immediate retirement of a verified, settled negative client generation. Otherwise reserve additional SSD space until the failure is disposed of. If 178 GiB is not available for the next site the run stops; no failed disk moves to HDD.

The only full result is `report.json` with 36 + 4 + 2 + 1 IDs and `acceptance=false`. An observed application failure or an identified startup/device failure can continue after clean shutdown and integrity checks. `partial.json` is diagnostic only. Loss of authority, transport, shutdown, integrity or storage proof stops the run. Fence incomplete attempts immediately. Never replay initialization, enrollment, consent, or a gesture. A fence forbids continuing or reusing the attempt; it is not in itself a reason to keep a synthetic disk.

### Retention

**Diagnostic rotation.** A reviewed two-SSD campaign records an ordered `.p0-iterations` entry before any lane. The most recent three attempts in that archive count together, including failures. Closing the recorder seals diagnostic identities and digests, then automatically removes older sealed flight streams, memory and VM logs under the shared lock. Holds, unresolved retirement, unsealed interruptions, unregistered histories and required failed-launch proof are protected. Altered files, open writers or an interrupted `diagnostics.pending` require inspection. Compact contract, result, shutdown, hash and pruning receipts remain. Expired recordings cannot be replayed as complete coverage. No diagnostic operation deletes disks, encrypted backups or custody. Use the single archive pool `ARCHIVE_POOL=/mnt/stack/p0-qualification` across builds, a new output name each time and `LOCK=/var/tmp/p0-assure165/ssd.lock`. The two mounted filesystem UUIDs, lock and archive location are enforced before preflight. Keep every input (including bundles), pool and custody directory on the approved mounts, without symlinks. Strip inherited ACLs and setgid from pool roots. Preview eligible sealed diagnostics without deleting anything using `python3 -IB image/assurance_retention.py "$ARCHIVE_POOL" --lock "$LOCK" --diagnostics-plan`.

**Ordinary rotation.** Keep the latest three eligible successes **per lane** in enrollment order, plus holds. Only enrolled, settled generations participate. Review `python3 -IB image/assurance_retention.py "$ARCHIVE_POOL" --lock "$LOCK" --plan`. After independent review and confirmation that no external disk depends on these paths, replace `--plan` with `--prune REVIEWED_SHA256`. A `hold` excludes the lane from counting and rotation. A `retirement.pending` requires inspection, never automatic replay. Ordinary retirement of failed clients still requires explicit negative completion and settled claims and initializers. Never use storage pressure to waive these checks.

**At failure triage, decide whether the disk is needed, not whether the VM is safe to restart.** For isolated synthetic tests the default after collecting evidence is destruction, not archival. Assertions, commissioning errors, timeouts, incomplete initializers, an uncertain synthetic write or a missing clean shutdown do not justify a diagnostic hold on their own. Keep the contract, results, launch and serial logs, telemetry and disposition. No disposition authorizes a boot or changes the score.

- **Mandatory preservation:** stop if ownership, synthetic provenance, inactivity, isolation or evidence is uncertain; if an outside effect or dependency remains unresolved; or if real data, custody, a recovery source, an encrypted archive or a pending disposition is involved. Resolve the specific blocker separately. Never release these based on age.
- **Diagnostic hold:** only for a concrete investigation requiring the disk, including suspected corruption. Record the question, why telemetry is insufficient and the proposed read-only inspection. Review within 72 hours, or sooner when the investigation ends. No investigation means no diagnostic hold. At review, release unless there is a new documented reason to retain. An overdue or legacy marker requires review now, not automatic deletion. Do not include credentials.
- **Destroy-only review:** use the exact unregistered `clients` or `sibling` lane below. Require affirmative failure evidence, matching launch and custody records, and no successful or conflicting result. A private failed sibling pair before recovery can be discarded together; never delete the shared baseline. Other lanes, enrolled generations, ambiguous crashes and restored Workplace installations are outside this exception.

```sh
# LANE is an absolute path under this archive pool, e.g. .../run129/clients.
python3 -IB image/assurance_retention.py "$ARCHIVE_POOL" --lock "$LOCK" --failure "$LANE" --plan
# Only when a diagnostic hold is warranted, replace --plan with:
# --hold 'question' 'telemetry gap' 'read-only inspection'
# After review, replace --plan with:
# --prune REVIEWED_DISCARD_SHA256 --confirm-isolated
# If releasing a reviewed diagnostic or legacy hold, also supply --release-hold REVIEWED_HOLD_SHA256.
```

Check the actual hold text, failure evidence and exact disk list. Confirm all writers and guests have stopped, no external references or effects remain, and only synthetic disks would be lost. The tool rederives the plan under the storage lock, checks backing dependencies and acquires exclusive leases on the entire group before unlinking. It preserves the reviewed marker as `hold.released` and writes `discarded.json`. Never remove markers to force rotation. Use a fresh output directory, nonce and identity for any later attempt.

## What is preserved

`checkpoint/` contains source templates, not private work directories. The names reflect the dependencies between the original experiments; a numbered directory is **not** a version recommendation or an instruction to resume a run.

- `regression65all/`: the fail-forward supervisor (`chain`), scope and input binding, fresh client observer, combined database/OpenBao cold recovery, independent Workplace restoration, commissioned Caddy reload, negative controls and final assessment. Each lane gets its own stopped OS copy. Ordinary functional failure can be recorded without blocking the next independent lane. Missing shutdown or integrity evidence still stops execution. A provider-only or incomplete run cannot emit a full report.
- `devloop/`, `reuse/`, `playback32/`: writable overlay lifecycle, application selection, isolated manual journeys, preconditions, evidence and stopped-disk checks. The two `warm*/` files are source fragments consumed by the generators, not guest transcripts. `inventory.py` describes cumulative development evidence, never a single integrated score.
- `review120/`, `stage33`, `phone33/`, `social31/`, `book/`: source freezing, reconstruction and public-file update auditing. The batch 65 comparison was against installed generation 63, not 64. Generation 64 was staged on independent copies only. The historical templates include write paths; do not apply them to a baseline or a live disk.
- `bao64/`, `edge64/`: controlled cold-recovery and scoped edge launch/observer sources, including original permissions and isolation checks. `cold-fixture.patch` is the development-only change to the initialization response wait, not a retry or a change to threshold verification.

The 43 IDs consist of 32 applications and 11 providers. The coordinated development scopes are **36 + 4 + 2 + 1**. A gateway observed twice contributes one ID. Individual passes across different runs never contribute to this score. The four scopes use distinct lifecycles; this is neither one shared installation nor clean-install acceptance.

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

Other `@…@` markers belong to the original guest-observer generators. The patch reconstructs `regression65all/cold-fixture.py` from the **pre-port** `image/tests/assurance-bao.py`. Do not apply it again to the port. The checked-in templates retain historical generation references, digest checks and code generation; they are not a portable launcher. No host paths, permissions or keys should be inferred from a previous result. A checkout alone does not reproduce private commissioned state.

Keep disks, credentials, shares, custody claims, original intent, failed-attempt evidence, certificates, grants, local policy decisions, logs and build artifacts out of Git. Retention for registered standalone templates does **not** automatically cover these development workspaces. Do not prune a disk based on a run number or an apparent lack of use.

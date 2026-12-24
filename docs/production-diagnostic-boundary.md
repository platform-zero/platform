# Production and diagnostics in Platform Zero VMs

## Current boundary

Live diagnostics are allowed. Ordinary diagnostics must operate without provisioning a test person, granting a probe credential, injecting failures or seeding synthetic business data. [Continuous Assurance](continuous-assurance.md) is a separate Services-owned capability. Explicit commissioning may grant dedicated persistent assurance identities and isolated synthetic resources. This is not authority to reuse qualification actors, seed ordinary accounts, activate physical devices, contact external recipients or replay an uncertain write. A private operator console, process readiness checks, VM metrics and aggregate memory counters meet a different need from disposable case drivers. Classify by effect, not by directory or a string such as `fixture`.

| Purpose | What is allowed and where |
|---|---|
| Production | Services, initialization and operator render inputs in the guest. The domain operator root accepts `OWNER1`, not a lab record. |
| Build | Compiler, domain projection, [payload checks](../image/check-payload.py), [input checks](../image/check-input-bindings.py) and assembler on the host. The staging bundle still contains both projections. |
| Administration | Owner handoff, restricted decision management, recovery and release review. Never supply the qualification launcher or mount its data for a live site. |
| Qualification | Drivers, case actors, external template archive, private boot overrides and acceptance evidence. Only disposable sites, never promotion. |
| Diagnostic | Live: bounded service observation and telemetry. Disposable only: synthetic bootstraps, test CA, control bridges and fault injection. |
| Development | Local tools and the optional developer lane. Workplace remains a development target, not approved for live SSH. |

**Services.** The [builder](../image/domain/build.sh) checks the complete compiler package, including the lab issuer. The proposed operator image installs the reviewed owner projection and a hash of a deterministic [fixture archive](../image/domain/fixtures.py), leaving empty mount targets. The guest verifies the complete pinned projection without needing the lab issuer. The [disposable launcher](../qualification/full_stack/shared_vm.py) can attach `qualification.tar` read-only; its [temporary preparation wrapper](../qualification/full_stack/fixture_prepare.sh) hashes a private copy before extraction and overlays just template directories and policy inside the preparation service's mount namespace. The external fixture does not replace units, the OCI set, the initializer plan or the root. A production launcher must not accept unreviewed firmware inputs. See [cutover controls](../image/domain/production-cutover.md#current-commissioning-boundary).

The operator lock is **still empty**. The ordinary schema-1 full and disposable profiles are not operator images. Shared binaries and initialization code can still have profile-specific branches; this is not a claim of total code exclusion. CrowdSec now enrolls only the required local agent. It retains the isolated diagnostic input and decision console, not a `private-probe` bouncer. This does not establish real traffic detection or enforcement. The initializer identity changed: use a fresh site; never edit a returning site's journal. The legacy Grafana history handoff now requires an explicit compiler policy, not just a directory.

**Workplace.** [Memory telemetry](../image/guest/memory.py) is shared guest infrastructure. Only the disposable [launcher](../workplace/tests/diagnostic.py) supplies static first-home creation, and only the test admission unit maps its disposable CA to a signing credential. Regular startup requires existing homes, and local admission has no default signer. See [Workplace](../workplace/README.md).

### Inspect either finished image

For a trusted, standalone, stopped build output (not a site disk), as a non-root user:

```sh
TMPDIR=/path/to/private/scratch python3 -IB image/inspect-shipping.py ROOT.qcow2 > inventory.jsonl
```

Allow scratch space for the virtual disk, extracted boot partition and SquashFS. Discard partial output on failure. Compare reports from the same squashfs-tools version. The first records hash the QCOW2 and expected EFI/GRUB/kernel/initrd/SquashFS files. Subsequent records preserve the `unsquashfs -pf` metadata lines (including modes, ownership and links) and hash regular files, including actual embedded OCI archives. Review service links, drop-ins and helpers as well as Quadlets. This is report-only; it does not unpack OCI layers or initramfs, enumerate arbitrary extra boot files, or establish runtime behavior. The assembler separately rejects unlisted or missing archives, containers and referenced networks. Neither check replaces the reviewed bundle/image pins or fresh-site qualification.

---

## Historical investigation (before this change)

The findings and links below refer to the earlier layout, not today's deployment status. Doctor and the host controller have since been removed.

Offline investigation at `e5c656c05167` on `main`, including the working-tree changes present during inspection. Scope: the Debian Services and Workplace builders, not the retired host controller. This is not a release inventory, a boot result or deployment approval.

**`OWNER1` is a commissioning policy, not a production-only image.** The [cutover proposal](../image/domain/production-cutover.md#current-commissioning-boundary) deliberately requires the same root bytes to support both disposable `FULLSSO13` sites and a fresh operator site. That is a different guarantee from excluding diagnostic capabilities from the root. The [operator release lock](../image/domain/install.py#L11) is empty. The checked-in assembler refuses operator publication and [storage preparation](../image/domain/prepare_storage.py#L74) requires a unique admitted package for the image. This does not prevent building ordinary private or disposable images. None of these findings establishes a deployed exposure.

## Findings, in priority order

### 1. A shared first-boot job still provisions a probe

[CrowdSec r1](../graph/resources/fragments/v3/crowdsec/r1/fragment.yaml#L48) creates `/synthetic-logs/http.log`, enrolls the machine `private-fixture`, and creates the `private-probe` bouncer, writing its key to `/bootstrap/bouncer-key`. These are commands in the selected INSTALL job, not a test harness. The [SSO projection](../compiler/compat/kotlin/net/datamancy/platform/GuestCrowdsecAuth.kt#L10) retains the job; the [guest configuration](../compiler/compat/kotlin/net/datamancy/platform/GuestCoreSiteInputs.kt#L34) uses a [synthetic-only acquisition path and parser](../src/main/kotlin/net/datamancy/platform/CrowdsecRuntime.kt#L129). The [owner projection](../compiler/compat/kotlin/net/datamancy/platform/GuestOperatorSiteInputs.kt#L47) does not change either.

So an otherwise successful fresh operator install following this graph would still run that bootstrap. The image carries the recipe, **not a pre-generated key**. The private [decision console](../image/guest/guard-decisions.go#L39) uses `cscli`, not that probe key. Decide what operational input and machine identity are required; remove the probe grant from a production variant unless it has a reviewed consumer. Do not infer live detection or traffic enforcement from decision-management tests.

### 2. Template isolation works at a narrower boundary than image isolation

- [Schema-1 canonical full](../release/p0-canonical-full.json) is not the schema-2 `fullStack` qualification profile. Despite no `disposable*` request, its base setup [seeds 15 synthetic search documents](../compiler/compat/kotlin/net/datamancy/platform/GuestPostgres.kt#L162) and [generates a Jellyfin test tone](../graph/resources/fragments/v3/jellyfin/r1/fragment.yaml#L34). The [compiler](../compiler/compat/kotlin/net/datamancy/platform/CanonicalGuestCompiler.kt#L487) also emits some alternate rosters, e.g. Wiki, based on available services. Installed alternatives are not necessarily selected.
- The [compiler's `disposable*` fields](../compiler/src/main/kotlin/net/datamancy/platform/GuestProfiles.kt) are not an exhaustive capability list. `fullStack=true` expands eleven flags. [Domain assembly](../image/domain/build.sh#L14) uses the [shared release request](../image/profiles/full_selection.py), then [build-profile.sh](../image/build-profile.sh#L24) runs `pack.py` for full SSO, Workplace or lane review only. The packer runs **on the build host**; its [merged issuer and mail templates](../image/profiles/pack.py) ship, not the Python runner. Direct DoneTick instead copies a [qualification selection](../image/domain/build-direct.sh#L11).
- `--with-operator` [adds three members](../image/domain/owner_package.py#L13), not a replacement graph. The [guest checker](../image/domain/owner_release.py#L51) pins the complete projection, readers, owner and original **lab** realm. [Commissioning](../image/guest/site-commission.sh#L258) verifies the original claim; [rendering](../image/guest/site-render.sh#L89) skips alternate overlays for `OWNER1`. The operator gets one issuer subject, empty search data, no extra DoneTick signups and the owner media marker. Removing the lab realm alone breaks validation. Shared commissioning, rendering and [credential handoff](../image/guest/owner-access.sh#L12) code still understands lab roles.
- This extends inside OCI images. The [domain adapter build](../image/domain/adapters.py#L103) [compiles all top-level C# sources](../graph/components/jellyfin/oci/sso/build-plugin.py#L97), including [synthetic media provisioning](../graph/components/jellyfin/oci/sso/FixtureMedia.cs#L19). [Operator mode](../graph/components/jellyfin/oci/sso/Roster.cs#L50) does not register those services. Conversely, `alice` and `bob` remain Hub worker identifiers, not evidence of human logins: [operator settings](../compiler/compat/kotlin/net/datamancy/platform/GuestHubRoster.kt#L69) assign only `p0-notebook-owner`. A filename or string ban would both miss real behavior and reject legitimate bindings.

### 3. The assembled disk contains more than the bundle declares

[The assembler](../image/build-debian13.sh#L15) checks listed services have containers but copies matching units and archives by glob. It adds helpers, systemd units, links, drop-ins, compiled binaries and [domain ingress](../image/domain/install.py#L37) outside the compiler inventory. Named alternate directories also trigger installs.

[`images.tsv`](../compiler/compat/kotlin/net/datamancy/platform/CanonicalGuestCompiler.kt#L609) maps archive names to config IDs, not archive byte hashes. The operator [package digest](../image/domain/owner_package.py#L59) covers actual bundle files, including OCI bytes, and the QCOW2 pin covers the complete disk. These identify reviewed bytes but do not explain the installed file set. For example, the bundle’s container list omits the separately installed domain edge and its activation link.

The following inspection predates CA consolidation. The old disposable relay was removed in `2565a04`. The assembler no longer installs its orphaned `grafana-handoff` or `grafana-history-source`, and the unused injected Seafile relay fragment is gone. `grafana-people` still serves the current roster handoff.

I built and extracted three **nonbootable synthetic QCOW2s** through the ordinary, non-operator assembler. All contained the same commissioning, rendering and owner-access scripts. With empty service, image and policy lists, an inert extra `.container` and `.oci` were copied. Adding `site-grafana-templates` with the expected matching files installed `grafana-people`, `grafana-handoff` and a byte-identical copy of `image/tests/qualify-observability.sh` as `grafana-history-source`. `site-grafana-sso-templates` did not. [Native Grafana](../image/build-debian13.sh#L115) separately installs just `grafana-people` for its policy. The history script is sourced by a disposable handoff, not an enabled daemon. This proves inclusion, **not** execution, a compiler-produced mismatch or an operator-lock bypass.

### 4. Classify by purpose **and** destination

| Purpose | Examples and boundary |
|---|---|
| Production | Selected daemons, initializers, guest preparation, generated units and required OCI contents. Audit what runs and what it creates. |
| Build | Graph compiler, domain projection, image assembly and validation. The current packer is a build dependency producing qualification data. |
| Administration | Recovery and original-owner access; explicitly approved on-guest tools only. |
| Qualification | Case drivers, rosters, native witnesses and acceptance evidence. Administration should read versioned receipts without importing the runner. |
| Diagnostic | Transient observers, synthetic accounts and handoffs. Keep separate from operational observation. |
| Development | Local tooling and optional developer lane. [Workplace](../workplace/README.md) is a separate development VM, not a Services payload. |

Two additional boundaries need explicit checks:

- **Operator host:** importing [storage preparation](../image/domain/prepare_storage.py#L13) loaded `site_recovery_test_support`, `ovmf_test`, and six qualification modules via [receipt checking](../image/domain/release_receipt.py#L14). [Domain boot](../image/domain/appliance.py#L14) uses `shared_vm.fresh`: a disposable launcher, not a production supervisor. Both domain builders run [a test-only binding checker](../image/tests/check-input-bindings.py) whose `assert` checks vanish under Python optimization. An extra synthetic release input produced rejection normally and `PASS` with `PYTHONOPTIMIZE=1`. The independent operator pins do not rely on those assertions.
- **Workplace guest:** a fourth synthetic QCOW2 confirmed that [its builder](../workplace/build-vm.sh#L26) installs `qualification/full_stack/elastic_guest.py` as `memory.py` and enables `workplace-memory.service`. [Enrollment](../workplace/guest/enroll.py#L58) expects a disposable CA on `P0WORK`; [accounts](../workplace/guest/accounts.py#L191) supports a one-use static fixture. The test admission bridge and private CA are not installed by those copy steps. Keep this target development-only pending separate custody and telemetry decisions.

## Recommended first change

**Start with an independent, report-only image comparison, not a directory move or a new release pin.** Use an externally reviewed profile contract. The caller must request the target explicitly: missing operator files must fail a production build, not select an ordinary build. For each artifact record purpose, source/producer, destination (host, guest, OCI, boot input or site), allowed profiles, activation and privileges. Distinguish *present*, *selectable*, *enabled* and *created on first boot*. Unclassified additions should block production admission once the baseline is reviewed.

1. **Measure the final bytes.** Read the standalone QCOW2 without booting, support both FAT and ESP + ext4 layouts, and enumerate EFI, GRUB, kernel, initrd and SquashFS. Emit a sorted sidecar of paths, types, hashes, ownership, modes, links, capabilities/xattrs, package versions, unit enablement, drop-ins and effective Quadlet inputs. Include actual OCI archive, manifest, config and layer identities, with file/component inventories for nested images. Bind to the image, base, bundle, profile and reviewed source digests. Never inventory private site contents as release files.
2. **Compare independently before publication.** Keep the package/image pin. Reuse [layout checks](../image/test-uefi-qcow2.sh#L45); they are not a complete shipping list. Require exact set equality including approved assembler additions. Test surplus/missing units, alternate trees, archives, copied helpers under new names, activation links, changed metadata and unexpected base files. Use explicit validation, not `assert`.
3. **Check behavior separately.** Compare resolved principals, grants, inputs, initializers and seed operations against the selected profile. Test fresh isolated commissioning, reboot and restore with negative controls for probe keys, fixture records, foreign grants and profile fallback. Review the launch configuration too: [firmware-supplied observer units and drop-ins](../image/ovmf_test.py#L100) can change behavior without changing disk bytes. Extract the minimal build and administration contracts so those paths can be tested without the qualification tree installed.
4. **Resolve the release-policy choice.** If no lab capability may ship, build an operator-only root and exercise those exact bytes on disposable sites via supported provisioning. Keep any separate lab-root results distinct; changing the [same-pin two-site requirement](../image/domain/production-cutover.md#before-any-cutover) needs explicit review. If dual use is retained, inventory each permitted dormant capability and require an operator-only launch and original claim. Call that activation isolation, not payload exclusion. Do not relax the lock or rewrite existing [initializer journals](../image/guest/prepare-site.sh#L180).

## Evidence limits

Focused Python tests passed, including domain (49), database bindings (11) and roster composition (6), plus the stub-checker operator selector. An isolated source export passed eight existing Kotlin tests and a scratch probe of the schema-1 and full-SSO graph/render functions (118/119 install processes, shared CrowdSec commands, corpus and media branches). The default offline Gradle test dependency resolution failed; the scratch run used the matching cached Kotlin/JUnit JARs explicitly. Workplace admission tests lacked PyJWT. No real OCI set, domain export, admitted image, live site or boot was examined. The synthetic disks tested packaging only.

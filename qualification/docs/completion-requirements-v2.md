# Semantic completion requirements and real runner contract v2

**Implemented and unit-tested contracts, not native qualification. Qualification remains 0/2.** The manifest declares all 57 targets and 107 journey variants: 57 native, 28 browser and 22 Android. The current diagnostic census separates **5 missing exact adapter paths** from **83 incomplete phase declarations**; neither declarations nor related source establish a completed workflow. Missing APK pins remain explicit admission gaps. [Rapid completion](../../platform/docs/rapid-completion.md) records current executed checks and authorizes bounded integration through qualification, without subagents or coverage quotas.

## Client classification

`cases/official-clients.json` records a decision, rationale and references for all 39 selected products and 18 infrastructure/project workflows. This is classification of the selected supported products, not a claim no third-party clients exist. Classification does not attest binary availability, supported-version interoperability, approved origin routing or executed workflows.

The Android floor expands from seven to eleven targets: Donetick and ONLYOFFICE Documents/Seafile file integration are included; MAS and LiveKit require their own Element X composite journeys, not another target's observation. Huly's selected upstream documentation describes browser access and an unreleased native app; ERPNext's official apps were deprecated. Third-party Firefly/remotes/mail/DAV clients and generic OIDC authenticators are not relabelled official product apps. Browser coverage additionally includes ntfy, Alertmanager, Prometheus, qBittorrent and protected Kopia server UI.

Six historical APK pins remain unchanged except for correcting `mastodon-web` to the logical `mastodon` target and associating Element X with MAS/LiveKit. Donetick now has an exact reacquired-release-hash APK and independently reviewed certificate-of-those-bytes catalog row (not independently published vendor signer identity). ONLYOFFICE remains a separate candidate. Catalog pins and source declarations do not establish API34/API36 guest execution, installed custody, UI journeys or qualification; those prerequisites remain for the actual candidate.

## Manifest

`acceptance requirements` emits the compiled semantic policy. `cases/manifest.json` binds one shared executable `scripts/qualified-runner.py` to per-target feature adapters under `runners/`. A path declaration alone is not an implementation. `implementedPhases` declares INSTALL/RESTORE capability; either missing declaration is a structural admission gap, not proof that no related implementation exists. A declaration alone is also not runtime evidence. Feature owners must implement every declared semantic assertion rather than returning generic health checks.

Each case has `journey`, `variant`, `assertions`, `restoreAssertions`, `adapter`, `runnerFiles`, and `implementedPhases`. Stable keys are `target--journey--surface--variant`. Additional assertions may strengthen, not replace, requirements. Required restore assertions include original source-oracle readback, isolation, and no initializer replay. Ephemeral services record real absence/lifecycle invariants, not fictional persistence.

The acceptance definition hashes inventory/manifest, compiled policy, shared runner, adapter and explicitly declared transitive helper/metadata bytes. Missing helper files or changed bytes refuse admission. Imported helper scripts must be listed in `runnerFiles`; no generic dependency discovery is claimed. External native tools/browser distributions/SDK assets must also be supplied from the candidate's independently pinned artifact closure by the controller; accepting a scoped input file does not independently attest its origin.

HTTPS names in the manifest are requested contract routes, not permission to provision those names. The release controller must independently enforce its exact site policy, listener and generation isolation. No apex, wildcard, global trust alteration or ambient token is authorized.

## Execution and scoped inputs

```
acceptance execute-qualified products.json cases/manifest.json private-binding.json private-journal.jsonl expected-head new-private-artifact-dir [private-case-context-map.json]
acceptance execute-staged    products.json cases/manifest.json private-binding.json private-journal.jsonl expected-head new-private-artifact-dir [private-case-context-map.json]
```

Both require the current RUNNING journal BEGIN, exact candidate/generation binding, fresh evidence allocation and one attempt per slot. `execute-staged` writes `staged-<trial>-<phase>.*` and `stagedOnly:true`; it cannot satisfy the whole-trial evaluator or authorize activation. Staged RESTORE requires staged INSTALL and an explicit target generation distinct from both the pending install and qualified-restore generation; the caller still must prove native ownership/isolation. Qualified RESTORE requires qualified INSTALL and the exact pending restore generation. Separate slots allow pre-cutover checks without replaying or replacing real-domain qualification.

The optional input file is a real owned, single-link, mode-0600 JSON object mapping exact case keys to context objects; unknown keys/non-object contexts are rejected. Only that case's context is passed to its adapter. Credentials remain scoped file references, not inherited environment variables or command-line secret values. Context bytes are retained privately and hashed in the invocation; changed context fails execution and retained verification.

RESTORE source paths are **executor-selected** from the verified original INSTALL phase's retained artifact root. Caller-supplied `sourceInvocation`/`sourceObservation` are refused. INSTALL and RESTORE must share trial/candidate/case identity, but have distinct generations. The original phase is verified against its durable aggregate result digest before use, and the source artifacts/oracle are rehashed by the runner. The adapter must read original native objects without provisioning and return the same oracle object. Equality is additional protection, not a substitute for actual service readback or live isolation/initializer-retirement checks.

## Feature adapter protocol

The shared runner directly launches the candidate-pinned executable, without a shell:

```
adapter --request /private/case/adapter-request.json --result /private/case/adapter-result.json
```

Request schemaVersion 1 contains `invocation` (complete CaseInvocation), `url`, `context`, `artifactDirectory`, and `sourceOracle` (null for INSTALL). Result schemaVersion 1 must contain exactly `invocationId`, `assertions`, `artifacts`, and `oracle` alongside the schema version. Assertions must exactly match the phase-required names and be JSON booleans true; zero exit, absent results, integers, missing or extra assertions cannot pass. Oracle must be a nonempty object with original fixture IDs/digests, never secrets.

Artifacts are bounded private regular files with no aliases, links or traversal, referenced by exact SHA256. Reserved invocation/context/adapter records cannot be substituted as native artifacts. Fresh CREATE_NEW records are fsynced; an existing request makes an uncertain attempt non-replayable. The outer executor enforces time/output bounds, kills its owned process tree on failure, stops after the first failed prerequisite and preserves interruption. There is no retry of service effects.

Android preflight validates exact API34/API36 emulator identity, official target/package mapping, APK bytes and signing certificate against pinned catalog metadata. After the feature adapter drives the actual app, the framework reads the installed package path, pulls its APK into its own private temporary area, hashes it against the official pin and retains provenance. It never accepts a caller-provided package hash as authority, installs an app, or substitutes API/HTTP traffic for UI automation. Feature adapters still own login/workflow/denial and real browser/Android UI actions.

## Activation journal compatibility

Acceptance mirrors Platform's default-omitted typed update binding and `qualificationSnapshotId`. A typed update fixes source generation/bundle, future target, candidate/site and intent at PREPARED; its deployment remains null until the sole SNAPSHOT_VERIFIED→STAGED binding. It cannot turn a legacy unbound journal or recovery identity into promotion authority. Update identity and the resulting deployment remain immutable.

Rollback snapshot and post-real-domain qualification snapshot are distinct. `qualificationSnapshotId` may appear only at ACCEPTED, must equal the actual second qualified installation's functionally verified snapshot, and must remain unchanged through ACTIVATION_STARTED. It is mandatory for updates; historical records without it retain the original exact snapshot gate. Candidate digest, accepted head, second installation, install bundle, site, complete phase evidence and one-time consumption are still revalidated. This parser does not supply the missing controller update/migration/snapshot operations or grant authority from caller booleans.

## Historical compatibility and limits

Default-omitted optional fields preserve v1 serialization/digests. V1 manifests remain structural diagnostics and legacy execution only; qualified execution requires v2. The compiled expanded policy intentionally changes new v2 acceptance digests. Staged observations are explicitly nonqualifying.

Unit fixtures deliberately mock subprocesses/client results and are not native evidence. Incomplete feature adapters, external artifact availability and live validation are distinct gaps. A full manifest census is not a full-stack implementation claim. `Coverage.gaps` reports missing files, incomplete phases and missing APK pins before any runner allocation; qualification and public activation remain unavailable until genuine implementations and evidence satisfy every gate.

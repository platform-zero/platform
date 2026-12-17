# P0 Doctor and Stack Health

[Full-stack integration plan](full-stack-plan.md) · [Grafana proof and offline replay](../../qualification/doctor/README.md)

**Design proposal with a [working Grafana proof of concept](../../qualification/doctor/README.md), not an installed command or a live monitoring policy.** The implementation references below describe the Services VM and qualification code at `89952d9`. The proposed collector, hourly live journeys, automated vulnerability feed and repair workflow are not enabled by this document.

Stack Health should answer **what is failing, where, and since when?** Doctor should answer **what changed, what previously worked, and what evidence would distinguish the possible causes?** An operator must be able to collect and compare evidence without a model, including while Grafana, ingress or SSO is down. AI can explain observations and propose a repair. It cannot change a test result or authorize a change.

## Four independent signals

| Signal | Existing foundation | Proposed operating policy |
| --- | --- | --- |
| Vulnerability exposure | The [build](../../image/build-profile.sh) publishes the compiled bundle alongside the immutable VM image. `images.tsv` records the actual OCI image config IDs. | Inventory the finished Debian root and each selected image once. Check for new advisory data hourly and reassess every in-use inventory when it changes. Report local software separately. |
| Service availability | [Quadlets](../../runtime/compat/kotlin/net/datamancy/platform/RuntimeQuadlets.kt) use [native startup probes](../../image/guest/guest-ready.sh). | Every minute compare expected daemons with systemd and Podman, including missing units. Run short, staggered, reviewed non-mutating probes. A completed startup is not continuous availability. |
| User journeys | [Application-owned contracts](../../qualification/journey_core/README.md) describe behavior IDs, clients, effects and witnesses. | Run admitted continuous assurance (CA) journeys hourly on the actual site. Distinguish successful sign-in, returning-session access, action, independent readback and denial checks. |
| System resources | [VM sampler](../../image/guest/vm-metrics.go) → node-exporter → Prometheus → [Grafana](../../qualification/journeys/grafana/VM-LOAD.md). | Keep the existing faster cadence. Correlate CPU, memory, pressure, disk headroom, I/O and container activity with failures. Monitor sample age and absence, not just `up`. |

A service can answer its health endpoint while every user login fails. Report the four results separately. Show the last attempt, last success, evidence age and coverage. Distinguish failure, blocked, not run, stale, unknown and not applicable. A missed hour is a monitoring gap, not a pass or proof of a service outage. Budget and stagger work; do not silently drop assertions to meet a deadline.

The [timer](../../image/guest/p0-vm-metrics.timer) runs ten seconds after the previous sample finishes. [Prometheus](../../graph/resources/fragments/v3/prometheus/r3/prometheus.yml) scrapes itself and node-exporter every 15 seconds; the selected [fragment](../../graph/resources/fragments/v3/prometheus/r3/fragment.yaml) retains seven days. The guest sampler sees running containers, not the expected set, the hypervisor or a separate Workplace VM. Publish additional local summaries as independent, atomically replaced files under `/run/p0-metrics/`; do not overwrite `guest.prom`. Keep detailed incidents outside the metrics database. An independent observer and notification path are needed for loss of the guest or monitoring stack itself.

### Vulnerabilities: keep the inventory, refresh the assessment

A separate post-build job can generate a software bill of materials (SBOM) with Trivy without changing the VM build. Bind it to the exact release, OCI manifest/config identities, package ecosystem, distribution revision, scanner version and inventory coverage. Use the final derived images, not just the [upstream lock](../../release/upstream-refresh-2026-12-11.json). Verify that SBOM reassessment reproduces the relevant direct-scan findings before relying on it. Reinventory if the artifacts change, the analyzer improves or coverage is incomplete.

Sites with identical immutable bytes can share one authenticated assessment. A site must establish its installed release identity and account separately for local plugins or packages. Expose advisory database age, last successful check and last assessment. A failed update must not refresh the last-success timestamp. An unrecognized binary is unassessed, not clean. Count distinct advisories separately from package occurrences. A blank fixed-version field means no fix listed **for this package line**; distinguish upstream fixes, distro backports, successor packages and reviewed non-applicability. A package match alone does not explain an incident.

### Journeys: one actor model, two lifecycles

Share role definitions, actions and assertions. A journey declares which operations require a fresh fixture, which can be repeated, the resources it owns, and how to reconcile an interrupted action.

- **Qualification** provisions disposable actors and exercises first use, enrollment, destructive workflows and recovery on isolated installations. The [integrated SSO plan](../../qualification/journey_core/plan.py) lists 32 cases across 25 applications (25 web, six Android and one importer) and 11 non-scored provider contracts. A [two-site qualification result](../../qualification/full_stack/pair.py) is distinct from a single-site diagnostic. Neither proves the current production site works.
- **Live CA** would bind the same roles to explicitly enrolled, persistent synthetic identities. Use ordinary authentication and least privilege, not an administrator bypass or a real user's session. A synthetic owner owns only the test resource. Rotate and revoke credentials normally. The [operator-only commissioning profile](../../image/commissioning.md) does not authorize importing the disposable roster or silently adding these accounts.
- **Admission is per application.** Prove with an ordinary user that synthetic accounts and data do not appear in directories, autocomplete, feeds, search, business reports or notifications. Contain mail, federation and other external effects. Keep identities and actions visible to administrators and audit logs. If the application cannot isolate them, mark live coverage unavailable and retain disposable testing.

For example, a future Seafile CA journey could write a uniquely named synthetic file in a private library, verify the checksum as a member, verify outsider denial and remove only that file. After a timeout, reconcile by operation ID before doing anything else. Never retry an uncertain write blindly. Start with restricted reads: the [pilot](../../qualification/journey_poc/README.md) repeats only DoneTick assignment and Prometheus history reads on disposable sites. [`live-repeat`](../../qualification/journey_core/profiles.json) is **disabled**. Reading historical samples does not establish current scrape freshness.

## Doctor: collect facts before asking for an explanation

Proposed interface, not commands available today:

```text
p0 doctor collect grafana --since 24h
p0 doctor compare <last-healthy> <incident>
p0 doctor explain <incident>
```

### 1. Export expected state from the resolved graph

Use the [canonical compiler](../../compiler/compat/kotlin/net/datamancy/platform/CanonicalGuestCompiler.kt) output, including profile-specific projections. Derive a nonsecret map of products, units, image IDs, resource limits, dependencies, storage expectations and readiness types. Do not maintain a second service catalog. Normalize the `.service` suffix when comparing `services.list` to `initializers.tsv`. Check [initializer receipts](../../image/guest/initializer.sh) separately; completed jobs are supposed to be skipped on return. A manual Kopia task being idle or an RSS publisher being intentionally disabled is not a failed daemon.

Let each application add a reviewed diagnostic specification alongside its fragment. Reference fixed check IDs, expected lifecycle states, relevant journey steps, permitted output fields and troubleshooting notes. Do not embed arbitrary shell instructions or duplicate dependency edges. For example, Grafana can report the last recognized migration phase, database driver, listener state and native HTTP outcome. The [existing qualification probe](../../qualification/full_stack/grafana_probe.py) already does this without emitting raw log lines or response bodies.

### 2. Preserve a bounded incident timeline

The Services VM uses **system Quadlets and a rootful Podman store**, not Workplace's user session. A narrowly scoped guest collector reads local runtime state. The analyst receives a sanitized record, never the engine socket. Record changes before deployment, immediately after activation, at first verified health, on first failure and after recovery. Keep a bounded pre-failure history and coalesce repeated incidents. Reserve storage and time budgets so a full-disk incident does not trigger an unbounded dump.

| Proposed record | Contents |
| --- | --- |
| `manifest.json` | Schema, pseudonymous site, boot ID, profile, release and bundle digests, collector version, requested and actual time windows, missing sources, file hashes. |
| `expected.json`, `observed.json` | Expected units and dependencies versus unit state, image identity, exit reason when known, restart counts, mount status, resource limits and native check outcomes. |
| `events.jsonl` | Timestamped evidence IDs for unit transitions, Podman lifecycle events, resource observations, deployment changes and relevant application phase codes. |
| `checks.json` | Check ID/version, scope, route, client, runner and plan identity, outcome, failed step, independent witness and audit freshness where applicable. |
| `findings.json` | Deterministic differences, cited observations, alternatives, missing evidence, next allowed check and optional review proposal. |

Record times in UTC and use monotonic offsets within a boot. Compare like-for-like site, profile, check and lifecycle phase; identify changed releases explicitly. If only ten minutes of a requested day survive, show the gap. Do not infer events from missing logs. Use [boot supervision](../../qualification/full_stack/boot_progress.py) and [journey failure steps](../../qualification/full_stack/failure_steps.py) as examples of bounded classifications. Add a collection trigger to each failed CA assertion so a transient fault can be investigated after it clears.

### 3. Separate collection, analysis and repair

- **Collection:** select fields before writing the export. Never send raw `podman inspect`, environment variables, command lines, application bodies, user content, credential files, screenshots or unrestricted journals to the model. Keep restricted records local with access controls, retention and deletion policy. Treat captured content as untrusted data, never agent instructions. External disclosure requires separate review.
- **Analysis:** run deterministic comparisons first. An optional agent can read the exported record and version-matched, reviewed troubleshooting guides. The [Workplace CLI](../../workplace/clients/p0) is a possible front end, not a privileged collector. Start offline; no live MCP server is necessary. Any later request for more evidence must select an authorized, bounded check by ID, not an arbitrary command, file or destination. Enforce this outside the model.
- **Diagnosis:** separate observations, hypotheses, contradictory evidence and unknowns. Cite evidence IDs for each claim. Allow confirmed cause, probable cause, insufficient evidence and no fault demonstrated. Never overwrite the original result. An exit code of 137 alone, for example, does not establish an out-of-memory kill.
- **Repair:** propose a source diff or reviewed operational procedure with prerequisites, expected effect, verification and recovery plan. Validate changes on a disposable site, obtain operator approval for the exact action, check data compatibility and establish a recoverable point before mutation. A diagnostic snapshot is **not** a backup: [cold recovery](../../image/cold-recovery.md) requires a stopped `P0SITE`. Reverting the root does not undo a schema change. Never replay an initializer as a diagnostic. Repeat the failed assertion after repair and record the outcome.

## First evaluation: Grafana

Run `python3 -IB qualification/doctor/replay.py` from the checkout for the sanitized **disposable VM** incident and recovery sequence. The [evaluation notes](../../qualification/doctor/README.md) distinguish those observations from the synthetic startup example below. The CLI normalizes one sample at a time; it does not implement historical collection or agent-driven repairs.

The [synthetic incident](grafana-example.json) shows `start-post` at 0 and 22 seconds. At 1 and 21 seconds the last recognized log phase was `migrating`, there was no observed listener and the HTTP connection was refused. **Not ready at those times** is supported. **Database outage** and **stuck migration** are not. Check a comparable startup duration, migration completion and independent database health before recommending a change.

Replay normal startup, slow startup, a known dependency failure, stale telemetry, a healthy native endpoint with a failed user sign-in, and deliberately missing evidence. Include secret markers and instruction-like log text to test the export boundary. Measure unsupported diagnoses, correct abstention, useful next checks, disclosure failures and time to a verified cause. Repeat trials; compare deterministic checks alone against checks plus an agent.

Existing offline checks, from the checkout root (no guest or live journey):

```sh
python3 -IB qualification/journey_core/plan.py integrated-sso
python3 -IB qualification/journey_core/plan.py live-repeat --reads
(cd qualification/full_stack && python3 -B -m unittest test_grafana_probe test_boot_progress)
```

## External references

- [NVIDIA Network Operator AI Skills](https://docs.nvidia.com/networking/display/kubernetes2671/ai-skills.html) and [Launch Kit troubleshooting](https://docs.nvidia.com/networking/display/kubernetes2671/k8s-launch-kit/troubleshooting.html): `l8k sosreport` plus a reviewable investigation checklist. This is a Kubernetes networking example, not a P0 or desktop benchmark.
- [Original RHEL experiment (Japanese)](https://qiita.com/dsol_kimura/items/9d72d7b6cd9e501a299c): eight scenarios, one trial each. The report-based agent received full credit on the Nginx case; the live MCP agent received partial credit. Access to information differed. The lesson for P0 is to test whether the analyst asks for missing evidence, not to assume a particular speedup.
- Podman documentation: [API security](https://docs.podman.io/en/stable/markdown/podman-system-service.1.html), [Quadlet paths](https://docs.podman.io/en/stable/markdown/podman-systemd.unit.5.html) and [event backends](https://docs.podman.io/en/stable/markdown/podman-events.1.html).

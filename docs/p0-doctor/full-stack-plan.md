# P0 Doctor and Stack Health — full-stack integration plan

**Proposal, not activation authority.** Build one local evidence pipeline for Services, Workplace and independent client observations. Stack Health reports what is failing and for how long. Doctor compares evidence and recommends the next check. Neither can grant access, perform repairs, or convert a diagnostic into release acceptance.

## What the Grafana trial changes

The [disposable VM replay](../../qualification/doctor/README.md) caught three different states that a single green/red indicator hides: a broken PostgreSQL path with HTTP 200, HTTP 5xx after TCP recovered, and failed issuer navigation with HTTP 200. Preserve these as regression cases. A healthy process, reachable dependency, functioning application, successful user action and successful recovery are **different assertions**. A correlated dependency is not automatically a root cause.

The prototype has a fixed Grafana vocabulary, one-sample offline packaging, same-boot comparisons and a pinned replay. It trusts supplied release and browser evidence. It does **not** provide authenticated live collection, historical queries, a reusable VM fault launcher, or a tested model. Close those gaps before expanding dashboards.

## Scope and source of truth

At the planning baseline (`89952d9` plus the local PoC), `integrated-sso` selects **32 cases across 25 applications** and **11 unscored provider contracts**. The reviewed dual-profile rehearsal bundle has 119 service entries, 57 initializers and 45 OCI mappings. These counts describe that selection, not invariants for every image. The [15 Workplace integrations](../../workplace/DIAGNOSTICS.md) are a separate client surface. Do not add them to the 32-case score.

Generate coverage from the actual resolved release, not directory names, this table or the set of running containers:

- [Compiler](../../compiler/compat/kotlin/net/datamancy/platform/CanonicalGuestCompiler.kt) and final profile/domain projection → nonsecret expected inventory. Bind service names, required dependencies, image config IDs, mounts, resource policy, lifecycle and readiness to the release. Resolve aliases, template overrides and optional units. Keep `Requires`, ordering, network reachability and application dependencies distinct. A missing expected service must remain visible.
- [`plan.py`](../../qualification/journey_core/plan.py) and provider contracts → assertion IDs, clients, roles, effects, witnesses, policy exclusions, runner and plan pins. Join to application specs, not another copy of the journeys. Bind the selected commissioning policy independently of which templates exist in the image.
- Workplace build and admission inventory → expected system units, rootless user workloads, authorized peer bindings and client capabilities. Treat an idle lane as idle, not crashed. Do not enumerate another principal's private data to prove health.
- Produce the inventory before image sealing. Bind it to the final image SHA in a separate reviewed release record **after** assembly; do not put an image's own digest inside it. Verify installed identity from the trusted launcher, not a value supplied by the guest. Reject mismatched or untrusted inputs for current-health attribution.

Every selected unit, job, artifact, provider and journey gets an explicit disposition: observed, blocked, unsupported, intentionally dormant, or not applicable with reason. Fail review on an unmapped new selection, stale spec, unknown check ID or incompatible version. An explicit gap is not a pass.

## Runtime shape

```text
trusted release inventory ──────┐
Services system observer ───────┤    bounded, authenticated records
Workplace system/user observers ├──► local incident store ─► deterministic Doctor ─► CLI / optional Pi
independent client witnesses ───┤             │
release SBOM assessments ────────┘             └─► low-cardinality metrics ─► Prometheus / Grafana
independent watchdog ───────────────────────────► separate outage notification path
```

1. **Collect locally.** Use systemd timers, existing native probes and small one-shot collectors. Services uses system Quadlets and rootful Podman. A constrained helper may read privileged state for specific reviewed checks; no general socket, command, path or URL interface. Workplace separates system observations from opt-in user-scoped reports. Derive targets from the trusted inventory. Verify namespace and container identity across sampling; mark a restart during collection indeterminate. No host routing changes.
2. **Transport only facts.** Start with private, offline exports. For paired operation use authenticated, pinned peer transport with per-source identity, site binding, sequence, expiration, replay rejection and bounded queues. Provision signing capability separately from application credentials. A client can report its own observation, never attest a different observer or release. Offline imports from an unverified source are explicitly untrusted. No new public endpoint.
3. **Keep history outside Grafana.** Append bounded, versioned events and publish immutable incident bundles via temporary directory, file/directory sync and no-clobber rename. Keep durable records on separately budgeted persistent storage, not the immutable root or `/run`. Keep operator-only access (`0700` directories, `0600` files), audited exports and deletion. Snapshot access does not grant access to the guest.
4. **Serve two readers.** The operator CLI works offline from a console even when ingress, SSO or Grafana is down. Publish only counters and timestamps via separate atomically replaced `/run/p0-metrics/doctor-*.prom` files alongside [guest metrics](../../image/guest/vm-metrics.go). No incident IDs, usernames, arbitrary text or high-cardinality image hashes in metric labels. Grafana links to an authorized local review workflow, not raw logs.
5. **Detect loss of the observer.** An independent observer outside the monitored VM tracks heartbeats and scrape age. Its approved notification route must survive loss of Services. If none is provisioned, explicitly show that host/guest loss is not covered. Never present guest-only monitoring as independent availability evidence.

### Cadence and limits to validate

| Signal | Proposed schedule | Evidence / limits |
|---|---|---|
| Resource telemetry | Preserve existing completion + 10 s guest sampling and 15 s scrapes | CPU, memory, pressure, I/O, disk and inode headroom, OOM counters, throttling deltas, sample age. Compare matching boots and cgroups only. |
| Availability | Every minute, staggered | Expected vs observed units, missing containers, image drift, restart deltas, mounts and native readiness. Initial target: 4 concurrent checks, 3 s individual deadline, 45 s sweep; report overruns. |
| User behavior | Hourly **only where admitted** | One outstanding run per site, actor and resource; distinguish returning session from fresh login. Schedule heavy media/phone checks separately. Never retry uncertain effects to meet a schedule. |
| Vulnerabilities | Inventory on build/change; check advisory updates hourly | Verify feed freshness and reassess only on change. Keep coverage and last successful refresh independent of findings. |
| Incident capture | Deployment, first healthy, first failed assertion, change of failure and verified recovery | Initial targets: 30 min recent detail, 24 h compact history, 7 days incident retention, 256 MiB per VM total, 4 MiB per incident. Measure before enabling. |

Apply hard time, byte and process budgets before reading, not just before export. Reject unbounded subprocess output and hanging checks. Reserve free space for the appliance; stop optional capture before endangering application writes. Coalesce repeat failures, retain first/last timestamps and counts, record dropped ranges. Never silently discard pinned evidence. Missed intervals, blocked work, stale data and unknown results must not become success or fabricated downtime.

## Application rollout and first assertions

These are engineering assignments, **not** live permissions. The right column describes disposable proof first. Each application owns a small reviewed specification beside its selected fragment: fixed check IDs, safe field vocabulary, lifecycle exceptions, relevant journey steps, alternatives, next checks and recovery verification. Implement checks once; do not copy shell snippets into specifications.

| Wave | Scope | Minimum evidence and discriminating test |
|---|---|---|
| A | Grafana, Prometheus, node-exporter | Reproduce the pinned sequence with a checked-in disposable launcher. Separate lost scrape, stale series, failed dashboard authentication, missing Editor role and failed dashboard save. Run Doctor with Grafana down. |
| A | PostgreSQL, MariaDB, Valkey, Memcached, OpenSearch | Distinguish process, per-consumer path, verified TLS/authentication where authorized, query readiness, persistence policy and capacity. Test one broken consumer path against unaffected peers. Do not expose DB administrator credentials or infer durability from ping. |
| A | Caddy, Keycloak, auth gateway | Check exact route, certificate chain/hostname/CRL, issuer discovery, login, callback, subject and application permission separately. Test private exclusions and wrong audience. Distinguish a denied outsider from a failed authorized user. |
| B | DoneTick, Planka, Forgejo, Wiki.js | Assignment, card, issue and revision readbacks plus outsider denials. Start with existing DoneTick read-only behavior. Keep creation, collaboration and completion on disposable resources. |
| B | Seafile, ONLYOFFICE, SOGo, mailserver | Separate storage availability, sharing and revocation, coedit/save/callback persistence, draft UID and unread delivery. Validate realistic delayed saves and uncertain delivery without resubmission. |
| B | Firefly III and importer, ERPNext | Separate ledger, importer queue, committed transaction and native customer witnesses. No live financial entries, importer starts or company setup. Pending operator setup is not a daemon incident. |
| C | Element, Synapse, Matrix Authentication Service, LiveKit | Separate authorization, encrypted event, decryption, reply parent, signaling, admission and actual media. Exercise web and phone independently. No real-room messages or unsolicited calls. |
| C | Mastodon and RSS publisher, Jellyfin, Home Assistant | Separate private delivery from federation, playback from reachability, Recorder persistence from device control. Disabled RSS is expected. No publication or physical automation. Include stock phone clients. |
| C | JupyterHub, Jupyter Notebook, SearXNG | Separate Hub login, worker allocation, kernel, persisted output and isolation. Never execute a notebook during readback. Distinguish an intentionally empty corpus from failed search. No external query or provider inference by default. |
| C | CrowdSec, Kopia, qBittorrent, OpenBao | Check decisions, task receipts, recovery evidence, private boundary and sealed state according to policy. No live bans, repository mutation, torrent changes, unseal or custody operations. Preserve terminal private qBittorrent ordering. |
| D | Workplace and all 15 native integrations | Verify VM/peer health, SSH issuer, rootless storage/quota, original principal and lane bindings, scoped grant expiry and native readbacks. Cover Planka, Matrix, Forgejo, Wiki.js, Seafile, Stalwart, SOGo, DoneTick, SearXNG, Grafana, JupyterHub, Firefly, HA, Jellyfin and Mastodon. Test revoked lanes without owner fallback. |

Also classify supporting adapters, jobs, firmware/storage dependencies and selected services without a journey. Provider readiness is not a user journey. Do not infer deployment of every fragment in the repository.

## Continuous assurance admission

Keep [`live-repeat`](../../qualification/journey_core/profiles.json) disabled until **each** candidate has an explicit site, owner approval, identity, route, resource scope, permitted effects, rate limit, credential lifecycle and reviewed cleanup/reconciliation plan. No use of the real owner's session, disposable lab roster or blanket administrator role. Worklanes and humans use the same permission model.

1. Reuse the existing DoneTick assignment and Prometheus window reads on disposable sites. Prove no mutation using independent state witnesses; historical Prometheus data is not a freshness check. Then test Grafana returning-session role and dashboard reads.
2. Before any live admission, demonstrate with an ordinary non-test user that synthetic accounts and data stay out of search, autocomplete, feeds, reports and notifications. Verify isolation of email, federation, devices and external services. If isolation is impossible, leave the check disposable-only.
3. Use ordinary TLS, authentication and revocation checks. Track genuine Android package/signing identity and device availability separately. An offline phone is a coverage gap, not a web pass. Do not run hourly enrollment or repeatedly attempt MFA after a failed handoff.
4. Defer repeatable writes until read-only operation has passed a soak. Require uniquely owned resources, durable operation IDs, independent positive and denial witnesses, bounded cleanup and reconciliation after interruption. Unknown completion blocks further writes. Preserve evidence of duplicates. Never automatically replay a write, consent, login, initializer, delivery or revocation.

## Incident contract, diagnosis and operator experience

Use the [proposed record layout](README.md#2-preserve-a-bounded-incident-timeline). Add source identity, capture window, clock confidence, monotonic offsets, sequence, check version, lifecycle phase, coverage gaps and policy digest. Include only allowlisted fields. Validate schema, limits, signatures, hashes and anti-replay state before indexing. Keep originals immutable and add later interpretations separately. Cross-boot or cross-release comparisons must explicitly label differences and suppress invalid counter deltas; never silently use another site's baseline.

Proposed operator commands, **not installed**:

```text
p0 health                              # four signals, evidence age and gaps
p0 doctor collect grafana --since 24h   # requested and actual window
p0 doctor compare BASE INCIDENT         # deterministic deltas
p0 doctor explain INCIDENT              # evidence IDs, alternatives, next checks
p0 doctor verify INCIDENT               # only separately authorized read-only checks
```

Start with deterministic rules. Show the failed assertion, affected consumers, contradictory observations, last comparable success, missing evidence and the cheapest permitted distinguishing check. Give separate confidence for symptom and cause. Do not label an exit 137 as OOM without a matching witness. Preserve expected denials. Close an incident only after the original failed assertion and required independent witness pass; record native recovery separately from functional recovery.

Use [Workplace's existing CLI](../../workplace/clients/p0) as an optional front end, not a privileged collector. Add Pi only after offline analysis is independently useful. Supply sanitized, version-matched records and reviewed runbooks; no raw journals, command lines, bodies, private content, credentials, screenshots, sockets or unrestricted tools. Treat all evidence as untrusted. Enforce fixed check IDs outside the model. External inference and disclosure require separate approval. Evaluate deterministic-only vs assisted analysis on blinded incidents: unsupported causes, correct abstention, citations, exposure, time and next-check usefulness. Disable assistance on disclosure or authority violations.

A repair is a **proposal**: source diff or approved runbook, preconditions, compatibility, expected effect, recovery point and verification steps. Reproduce and validate on disposable infrastructure. Require separate approval of the exact live change. A snapshot is not a backup; use [cold recovery](../../image/cold-recovery.md) when needed. A root rollback does not reverse database migrations or preserve newer acknowledged writes.

## Vulnerability pipeline

Generate post-build SBOMs for the final Services and Workplace roots and every selected derived OCI image, including local adapters and separately installed plugins. Try Trivy offline against pinned advisory data; compare SBOM reassessment with direct scans before trusting cached results. Record scanner and feed identity, coverage gaps, distribution/backport information and package provenance. Share authenticated results for identical bytes; account separately for site-local changes. Count distinct advisories separately from affected occurrences. Test stale feeds, failed refresh, unknown binaries and a changed local image. A package match does not establish incident cause or authorize an update.

## Delivery gates

| Milestone | Deliverable | Evidence required to advance |
|---|---|---|
| 1. Reproducible vertical slice | `qualification/doctor/` replay, reusable isolated fixture, generated inventory, versioned schemas | From a clean checkout reproduce the seven Grafana observations on fresh fixtures, including independent browser verification and clean shutdown. Assert semantic transitions, not exact timing. Reject tampering, omitted dependencies, stale/duplicate evidence and unbounded output. |
| 2. Services coverage | Compiler export, guest observer, incident store, metrics, offline CLI; wave A | Every selected unit and job classified. Remove an expected unit, interrupt a consumer path, stop monitoring, fill the test budget and cut capture mid-publication. No false healthy status, torn record, credential disclosure or application write interference. |
| 3. Application integration | Waves B/C, journey failure triggers, provider evidence and dashboard | Map all 32 cases and 11 providers by generated ID. For each selected app demonstrate healthy, failed, missing-data and recovered cases; prove shared-dependency and isolated-client failures are distinguishable. Verify all web, importer and stock Android paths in disposable qualification. |
| 4. Workplace and external visibility | Wave D, peer evidence, independent heartbeat, offline incident transfer | All 15 native integrations mapped; expired/revoked access, wrong site, missing peer, guest loss and monitoring outage tested. No privilege inheritance or false independent-host claim. |
| 5. Exposure and optional analysis | Authenticated SBOM reassessment and offline Pi comparison | Validate feed failures and coverage. Run blinded diagnosis and prompt-injection tests. No secrets exported, unsupported certain diagnoses, automatic repairs or dependence on a model. |
| 6. Operational rehearsal | Rebuild, upgrade, restore, rollback and a proposed 72-hour disposable soak | Measure overhead, missed periods, storage growth, alert duplication, recovery and credential rotation. Stop timers and prove applications remain healthy. Restore original identities and work, handle changed boot IDs, and keep monitoring gaps visible. |
| 7. Admission decision | Signed-off per-check matrix, alert destination, retention/budgets and rollout/disable procedure | Review exact image and evidence. Requalify changed bytes on two fresh serial installations, 32/32 each, in an authorized real-domain test window. Live monitoring, synthetic accounts, external inference and production activation remain separate decisions. |

**First implementation batch:** extract the private Grafana fixture into a reviewed disposable-only test, bind its independent browser witness to the exact run, generate the release coverage report, and prove the console can explain a missing Grafana unit while the dashboard is unavailable. Do not start by installing a privileged agent or scheduling live writes.

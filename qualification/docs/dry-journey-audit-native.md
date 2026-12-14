# DRY journey audit: native, recovery and supporting suites

Companion to the [client/profile audit](dry-journey-audit.md). **A native manifest entry is not a client journey.** The 57 entries in `qualification/cases/manifest.json` are headless `NATIVE` definitions; `qualification/RELEASE.md` identifies the controller criteria as historical, not Debian VM release approval. They contain useful expected outcomes and restore rules, not a ready-made live runner. Do not resurrect retired controllers to make the inventory green.

**Static reconciliation:** 38 entries declare INSTALL+RESTORE (`I/R` below), two only INSTALL (`I`), 17 no implemented phase (`—`). `python3 -B qualification/scripts/guest-case-inventory.py` joins the 36 selected Debian fragment entries to the native manifest: 34 match; 21 of the 34 declare both phases with referenced files. `keycloak-auth-gateway` and `wikijs` lack a direct native manifest match (not a claim that gateway or Wiki lack Web tests). There are also 23 manifest targets outside that selection. These counts are declarations, **not test passes**.

**Migration rule:** each row below refers to the manifest's `serviceId`, its `adapter` and named assertions. Exact IDs make the source searchable without maintaining a second file index. When porting a still-relevant check, share the smallest domain assertion (e.g. equal bytes, actor identity, or unchanged record). Keep separate behavior IDs and drivers for CLI, browser, device, service protocol and recovery. An isolated restore must read the *original* expected state with the source fenced off, not create new state and read it back. Never schedule any native suite against production by virtue of an INSTALL/RESTORE declaration. “Separate” below means an explicitly selected diagnostic/recovery lane, not T5.

| Native serviceId | Declared | What to change or keep separate |
|---|---|---|
| alertmanager | I/R | Retired on current VM. Separate delivered/resolved alert evidence from durable silence readback; never fire or silence a live alert as a repeat. |
| alloy | I/R | Historical log forwarding/foreign-source control; retain synthetic streams in an isolated logging suite, not a user journey. |
| backup-restore | I/R | Lifecycle suite, not a login. Parameterize archive/custody/source fence; never run retention, fault injection or source-resume on a live site as a canary. |
| bookstack | I/R | Legacy page/history/search/attachment; archive by product, do not transfer evidence or permissions to Wiki.js. |
| caddy | I/R | Reuse allowed-host/chain assertions only. Separate historical per-host HTTP-01 renewal tests from current DNS-01 plus guest reload; neither authorizes public port 80. |
| crowdsec | I/R | Split synthetic detection from decision expiry/revocation. Reuse ID/state checks, not LAPI custody, in operator journeys. |
| donetick | — | Missing native phases; reference the task history/member boundary if ported. Do not promote direct APK or browser results to native restore. |
| element | — | Split encrypted history/attachment and recovered-device-key checks; live chat does not establish device recovery. |
| erpnext | — | Keep posted synthetic accounting and scoped jobs in a disposable business/recovery lane; Customer UI creation proves neither. |
| firefly-iii | — | Share balance/transaction identity checks with ledger/importer, but bind original import and financial state separately on restore. |
| forgejo | I/R | Separate Git commit and CI-job proofs from private issue/comment. Share record identity only; no jobs or repository writes from a read profile. |
| grafana | I/R | Share known dashboard and actual data-result assertion; restore must recover original dashboard/role, not save another. |
| homeassistant | I/R | Bind virtual entity and automation IDs to test site. Notification delivery is separate from Companion UI, recorder history or ordinary state reads. |
| huly | — | Non-selected legacy collaboration/search. No new profile; preserve unsupported status. |
| human-agent-authorization | — | Withdrawn parity claim; keep explicitly disabled. Do not equate scoped access with sharing/revocation parity. |
| identity-onboarding | — | First-use enrollment and retirement only on disposable principals; factor returning sign-in out for user journeys. |
| jellyfin | I/R | Share item/identity and authorized synthetic clip readback. Keep original media bytes on restore; streaming/position changes not read-only. |
| jupyter-notebook | — | Factor saved output/file identity; kernel execution needs a disposable worker, not a read-only attach. |
| jupyterhub | — | Separate home/worker allocation, quota/refusal and retirement from Hub login; no worker lifecycle in T5. |
| keycloak | — | Separate first-use/TOTP, session revocation and relying-party exchange; keep restore-specific identity checks independent. |
| keykeeper | — | Native Bao CLI/OIDC, caller grants and KV CAS are their own capability set. No store updates or credential material in journey receipts. |
| kopia | I/R | Keep encrypted snapshot, wrong-key refusal and original file hash restore; never substitute an SSO verification receipt. |
| livekit | — | Distinguish TURN/relay, encrypted media and wrong-key assertions from Element/MAS login, private RTC and HTTPS signaling. |
| loki | I/R | Historical owned-log and retained-history queries; exclude from current VM routes; no reading production logs as canaries. |
| mailserver | I/R | Bind local sender/receiver and original MIME hash. Native SMTP/IMAP and relay denial are distinct from SOGo Web delivery. |
| mariadb | I/R | Per-engine transactional commit/rollback and cross-schema checks on a disposable database. Never grant SQL to the client runner. |
| mastodon | I/R | Keep native OAuth streaming/media separate from Web/phone private mention; no creation, notification or federation on repeat. |
| mastodon-rss-publisher | I/R | Separate publisher gate/deduplication and uncertain-send reconciliation from social login. Preserve disabled state; no live publishing. |
| matrix-authentication-service | — | Provider contract for subject binding/delegation/token denial. Supply to Element/RTC as a dependency; never count provider health as chat. |
| memcached | I/R | Keep ephemeral restart/loss contract distinct from durable restore; isolated cache keys only. |
| node-exporter | I/R | Keep native authenticated scrape/collector denial separate from the inherited Prometheus UI and its freshness check. |
| ntfy | I/R | Legacy delivery/expiry/history. Retain original event ID across restore; no external notification or new VM selection. |
| onlyoffice | — | Keep callback authenticity/non-replay as a disposable server integration; share final file-hash read, not callback authority, with Files. |
| openbao | — | Keep sealed boot, threshold, recovery and root retirement a dedicated custody exercise; never automate unseal as a user journey. |
| opensearch | I/R | Separate test-index create/query and foreign-index refusal from restored hit readback. No index lifecycle on live data. |
| pi | I/R | Historical authenticated model request/provider binding; separate subscription/tool effects and uncertain-tool reconciliation. No production spend/tool call from suite discovery. |
| planka | I/R | Share card/list/history identity; preserve original comment/move on restore without accepting terms or moving again. |
| postgres | I/R | Reuse transaction outcome assertions with MariaDB only at contract level; keep PostgreSQL roles and cross-database boundaries engine-specific. |
| prometheus | I/R | Separate rule evaluation from bounded sample query. Restore compares original labels/value/timestamp, not a later fresh sample. |
| qbittorrent | I/R | Isolate native private-peer transfer and original session history. Do not conflate with no-peer terminal SSO tag actions; never create a live peer. |
| rss-jobs | I/R | Preserve scheduler checkpoints, first-poll silence and publication gates; no scheduled sends or poll reset in T5. |
| rss-pack-analysis | I/R | One parameterized pack contract: bind this pack's exact membership, account/attribution and prior checkpoint. No publish. |
| rss-pack-aus | I/R | Same pack contract, Australian national scope and its own account/checkpoint. |
| rss-pack-aus-state | I/R | Same contract, state scope; assert no use of national or other pack credentials. |
| rss-pack-china | I/R | Same contract, national selection with its own membership/binding. |
| rss-pack-china-state | I/R | Same contract, state selection with its own checkpoint and membership. |
| rss-pack-tas | I/R | Same contract, Tasmania selection; never infer from the Australian pack result. |
| rss-pack-us | I/R | Same contract, US national membership/account/checkpoint. |
| rss-pack-us-state | I/R | Same contract, US state-specific membership/account/checkpoint. |
| rss-pack-world | I/R | Same contract, world selection; never aggregate other pack passes. |
| seafile | I/R | Share file digest and revocation assertions. Restore original bytes and grants; sync conflict needs its own isolated writers. |
| searxng | I/R | Bind test corpus and disabled public engines. Do not load synthetic search documents into the operator index. |
| sogo | — | Share draft/MIME read; calendar/contact and keyboard composition need distinct cases, not credit from Web delivery. |
| synapse | — | Keep recovered keys, encrypted room history and media authorization as distinct restore checks; ordinary Element sign-in cannot supply them. |
| tuios | I | Isolated session target/managed-agent/detach lifecycle. Never attach to or reconcile a real user's pane; restore undeclared. |
| valkey | I/R | Keep durable key and queue lifecycle, ACL denial and ephemeral data semantics separate. No canary enqueues on application queues. |
| worklane | I | Isolate workspace creation/retirement and rootless storage binding. No production workspace lifecycle; restore undeclared. |

## Suites that should not become client journeys

| Suite family / evidence source | Recommended treatment |
|---|---|
| Kotlin graph, contracts, rendering and generated configuration (`src/test`, `contracts`, `compiler`; module-local tests under `graph/components`) | Keep offline. Add cross-checks for auth capabilities, manifest/registry coverage, org-approved origins and disjoint fixture roles. A synthetic render or unit pass is not a live service. |
| Guest commissioning/rendering plus `image/tests`, OVMF boot/identity/PKI, `qualification/full_stack/test_*` | Keep as contract, lifecycle and harness regression layers. Add profile planning tests for no accidental VM/DNS/mail/actor provisioning, no fallback on an unexpected first-use prompt and no missing witnesses. Do not import their privileged helpers into live clients. |
| `image/cold-site.py`, `test-cold-site.py`, `test-kopia-manual-ovmf.py`, restored-site checks | Separate lifecycle suite with source disk stopped, independent archive and restore, same site binding, real reboot/readback and cleanup. An offline hash/FS check is distinct from a restored boot; neither proves current external access. |
| `image/domain/{verify,smoke,certificates,release_receipt,prepare_storage}.py` and domain tests | Split read-only preflight/receipt checks from renewal, commissioning and cutover. Public DNS/TLS checks can have a live profile with an approved origin but are not authenticated app actions. Do not let test selection invoke ingress, lease or storage writes. |
| `full_stack/{boot_progress,elastic_memory,grafana_probe,terminal_transport}.py`, `journeys/grafana/vm-load.py`, `journeys/keycloak/virtio-mem.py` | Infrastructure/performance diagnostics. Preserve their machine, capacity and isolation gates; never introduce host pressure, attach hardware or remove NICs on a durable site for a repeat check. |
| `qualification/src` acceptance controller, `qualification/scripts/qualified-runner.py`, historical host scripts and `scripts/test-persistent-*`, `scripts/test-private-*` | Preserve phase/evidence semantics and inputs; inventory only here. No historical INSTALL/RESTORE loop or generation tooling is a production VM scheduler. Archived trials are not pending work. |

Recheck coverage without starting a service: resolve `required_cases(True)` in `qualification/full_stack/catalog.py`; reconcile with journey directories, tracker rows and actual `actions.suites(True)`/APK bindings. Run `python3 -B qualification/scripts/guest-case-inventory.py` for the *separate* manifest/selection join. Re-audit when auth routes, app pins, a client's behavior or an effect policy changes. This document does not change the manifest, declare missing phases implemented, or make past receipts transferable.

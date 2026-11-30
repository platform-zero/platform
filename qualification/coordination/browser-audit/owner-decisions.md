# Browser qualification: decisions for the release owner

Readout of 22 committed source-audit handoffs at baseline `f1deca3`, plus the four original lanes. This is a decision sheet, not a release change, a test queue or evidence of a product failure. The fixes in worker branches still need coordinator review. No Android scope.

## Decisions worth making once

1. **People.** Approve named, app-scoped, separately credentialed test people on explicitly opted-in disposable sites: a permitted person, a collaborator or viewer where the workflow requires one, and a signed-in person without access. They do not inherit each other's permissions. Never use a setup admin, a bot or a visitor who simply isn't signed in to stand in for a person. Decide who may grant each membership. Never retrofit a real site.
2. **What people do.** Approve neutral, invented records for each supported workflow, created through normal product actions once. Recovery reads the same original; it never recreates it. Some workflows need an authorized, one-time commissioning step before any ordinary user can begin (company setup, home automation, private mail, etc.). Keep that separate from the human workflow. Do not automate site terms or legal consent on someone's behalf.
3. **What has no browser UI.** Keep manual Kopia and the disabled standalone onboarding page out of appliance *browser* claims, visibly marked not applicable/unsupported if approved, not passed. Keep manual backup/restore and native Keycloak account first use as separate requirements. Do not expose new endpoints just to turn a row green.
4. **Decide the few deliberately closed or underspecified products.** Jupyter, Matrix calling and OpenBao each need an explicit human operating model; the choices below are independent. A decision to defer a feature is not a successful test.
5. **Observe reality, name stronger claims separately.** Decide whether the monitoring baseline is real local metric history and a saved alert silence. A specific generated metric, fired rule or delivered alert additionally needs an approved source/rule/private receiver. Never report a saved silence as delivery. Likewise, keep upstream-client compatibility separate from the appliance's actual UI.

## One line per service or linked pair

| Service | What is missing or needs a decision |
|---|---|
| Wiki.js | No product choice. Attempt 3 produced INSTALL, reboot and restore receipts. The timed offline final review did not finish; no pass claimed, no replay needed. |
| Seafile | Owner → read-only reader → nonmember journey is already agreed. V4 component preflight passed without starting anything; real sharing/recovery and independent review remain engineering work. |
| ntfy | Reader UI decision is settled. Approve an app-only reader, a separately signed-in denied person, a write-only publisher, personal tokens, and seven-day retention. No shared reader, staff rights, or stock SPA change. |
| Jellyfin | Keep native media access on hold. The pinned build has a historical anonymous HTTP 200, not a recorded anonymous body match in the reviewed summary. Engineering should audit retained evidence/provenance; don't qualify on UI hiding or rerun the same build. A reviewed fixed artifact would be needed to lift the existing admission hold. |
| DoneTick | Name an assignee, someone outside the circle, and an edge outsider. Engineering must verify which server/UI build ships (upstream or the typed-not-found fix) and cover assignment/completion. |
| Forgejo | Only a bootstrap administrator is supplied. Approve a non-admin repo owner, a collaborator who may comment, and a signed-in nonmember. |
| Planka | Approve a genuine board nonmember and who reviews/accepts terms on first use. No scripted acceptance or accepting terms again after reboot. |
| Mastodon | Approve ordinary humans for restricted posting, recipient if delivery is claimed, and nonrecipient. RSS bots and the observer are not people. |
| SOGo | Approve two ordinary groupware users with matching private mailboxes and draft storage. Verification-only mailboxes cannot serve as writable mail accounts. |
| ERPNext | Choose the original test company and setup defaults. Supply a ledger operator and a separate low-privilege user, not the setup administrator. |
| Firefly III | Approve two people in separate financial administrations with private wallets; identify who performs the initial accounts/import consent. Engineering must see whether the stock form works through the selected route. |
| Home Assistant | Start with human onboarding, a regular user, a harmless automation and an original history/notification record. If the chosen notification is transient, choose what durable user-visible outcome matters rather than recreating it. |
| ONLYOFFICE | Approve a dedicated document where a second editor can edit, then lose access. Use a separate read-only viewer if claiming viewer permissions too. Do not promote Seafile's read-only actor. |
| Prometheus, Grafana, Alertmanager | The appliance has real local self-scrapes; it lacks the named sample `42`, its firing rule and a delivering receiver. Choose real historical samples and silence as the base; approve a separate private end-to-end alert fixture if delivery is required. Grafana also needs a real Viewer and an original dashboard. |
| Element, Matrix Authentication Service, LiveKit | Approve who may use chat: two ordinary members and a nonmember, private room admission and original encryption-key recovery. Separately decide whether in-image browser calling and relayed media are supported through Element. Engineering must verify MAS↔Synapse connectivity, the actual call client and permitted private media path. An SDK demo is not a human call. |
| JupyterHub, Jupyter Notebook | Hub refuses all human logins; standalone Notebook has no browser route. Recommend one supported browser path through Hub, two separately owned workspaces and an unallocated user. Keep standalone separate; no second exposed route unless explicitly wanted. |
| OpenBao | Native vault UI is in scope, but a sealed vault is not a user workflow. Name who holds separate recovery shares and who may initialize/unseal a disposable vault, retire bootstrap authority, and assign one member while leaving another user unassigned. No automatic unseal or root token for the suite. |
| qBittorrent | Approve an isolated temporary peer with inert test data and a stop-before-backup requirement. The UI has one application account: test gateway access separately from app login, not invented per-torrent user roles. No public peers. |
| Kopia | Manual offline backup by design. Recommend no appliance browser claim; keep original password/snapshot recovery as a native requirement. |
| Keycloak (including onboarding dependency) | Native account first use ships; standalone onboarding is intentionally unavailable. If an additional signed-in denial is claimed, specify a safe action the ordinary user may not perform. Engineering owns the login-form checks. Historical pass is not a current-release pass. |
| SearXNG | Search workflow already exists. For group denial, approve a separately verified person outside the permitted groups. Engineering owns checking that a denied export contains no results. Historical pass is not a current-release pass. |

## Not owner homework

The coordinator owns reviewing/integrating worker branches; replacing legacy hosts and identities with exact guest bindings; distinguishing signed-in denials from login redirects, blank screens and generic errors; binding visible content to the original saved record; preventing retries of uncertain writes; and checking the reviewed service-specific browser frame/socket paths without broadening other apps' access. Provenance, private network wiring, selectors and independent receipt verification are engineering work. None of those require a weaker permission policy. Even after product decisions, offline controls are not a fresh appliance qualification.

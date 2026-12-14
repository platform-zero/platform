# P0 Workplace — implementation plan

**Proposed v1 · 14 December 2026.** This is a design, not a deployment or qualification result.

**One Worklane, one identity, many processes.** Alice can open her Research lane, run two Pi sessions and leave a script working after she disconnects. When any of them uses the lane’s credentials to comment on a PLANKA card, the author is Research. Alice keeps her own account. Changing models or replacing the container does not change who Research is.

## 1. Build a companion appliance

```text
Physical host (KVM)
├── P0 Services VM    ──┐   Keycloak, OpenBao, applications and databases
│                       │   Private bridge (no LAN uplink)
└── P0 Workplace VM   ──┘   SSH, Linux accounts, Worklane and rootless Podman
```

Build Workplace as a sibling Debian 13 VM using the [existing image approach](../image/README.md). Give it an immutable system image, a separate persistent disk and its own resource limits. Boot, upgrade and recover it independently. Services must work without Workplace.

Use a second virtual NIC on each VM for the private link. On Workplace, resolve ordinary application names to the Services VM’s private ingress address. Keep HTTPS certificate checks and application authentication intact. Allow only approved endpoints, not direct access to databases, container networks, host management or disks. Provide general outbound internet access separately, blocking unrelated LAN and infrastructure destinations.

## 2. Admit people through SSH

- Offer public SSH at `workplace.datamancy.net` under the same identity and security policy as other public services. Use Keycloak SSO and MFA to obtain a short-lived SSH certificate. Verify whether OpenBao can provide signing under that policy. No SSH password fallback.
- Require explicit `workspace-users` membership. On first authorized login, provision a Linux account bound to the verified issuer and subject. Enter Worklane, not an unrestricted VM shell.
- Allow multiple concurrent lanes under aggregate per-account CPU, memory, storage and process limits. Revocation must block new access and end existing access within a tested time bound. Preserve the data.
- **Bring your own model provider:** connect supported providers once per account for use across its lanes. Keep long-lived provider credentials outside containers. Model access does not grant the owner’s application permissions.

## 3. Build Worklane 2.0

Keep Worklane a small Bash/fzf launcher: `create`, `list`, `open`, `stop`, `delete`. Discover containers through Podman labels. Keep identity and persistent data independent of container IDs.

- **Execution:** build `workplace-base` and `workplace-dev` with Debian Containerfiles. Use rootless Podman, a non-root user, a read-only system, no privilege escalation and no host container socket. Install personal tools in the writable home; rebuild images for system changes.
- **Persistence:** keep projects, configuration and local memory with the lane. Detaching does not stop work. Restore running lanes after reboot without restarting deliberately stopped lanes. Treat permanent deletion separately from stopping or replacing a container.
- **Interface:** v1 ships SSH and TUIOS only. `open` attaches to the lane’s desktop; closing the desktop must not define the lane’s lifetime. A lane can run unattended without TUIOS or Pi.

**Future desktop option:** a graphical profile could supply another image and a way to attach to its session. It must reuse the same identity, permissions, storage, quotas and lifecycle. No GUI packages, display server, remote desktop service or browser terminal in v1.

## 4. Give each lane its own application identity

Follow the [application principal rules](application-principals.md). Give each lane a persistent UUID and independent Keycloak principal. A name such as `alice_research_a72f9c31` is a display handle, not the identity binding. Preserve the verified issuer and subject across restore.

- All tools in a lane can use its files and capabilities. Pi is a tool, not a separate security boundary. Use another lane for different permissions, private memory or separate authorship.
- Grant access through each application’s ordinary memberships, roles and resource permissions. No inherited owner permissions, separate agent ACL or per-model accounts. Explicit delegation must be scoped, revocable and record both parties.
- Keycloak login alone is not an application API credential. Where needed, map the verified caller to its native account and use OpenBao for long-lived credential custody. Leave operations unavailable if permissions and attribution cannot be preserved.

## 5. Develop the native suite in parallel

Start with PLANKA for request/response operations and Matrix for persistent encrypted messaging. Prove credential issuance, renewal, revocation and native permissions before treating a client as ready.

| Purpose | V1 targets |
| --- | --- |
| Communication and scheduling | Matrix, Mastodon, Stalwart, SOGo |
| Tasks | PLANKA, DoneTick |
| Knowledge and documents | Wiki.js, Seafile |
| Code and computation | Forgejo, Jupyter |
| Research and visualization | SearXNG web search, Grafana dashboards and queries |
| Finance, home and media | Firefly III, Home Assistant, Jellyfin |

Use the existing `bao` CLI separately. Defer ERPNext. No direct Prometheus client or search ingestion service.

Share documented protocol clients across a scriptable CLI, thin stock Pi extensions and optional MCP. Supply site settings at runtime and load reviewed `SKILL.md` guides on demand. Clients must also work outside Workplace. Applications own collaboration state; incoming events do not authorize action.

Use an existing Matrix SDK for encrypted messages, replies, reactions and attachments. Persist device and encryption state. Calls remain a human feature. Humans edit documents in ONLYOFFICE; lanes use Seafile and document libraries, returning a separate draft when formatting or concurrent edits are at risk.

## 6. Test, fix and rerun until all new or modified journeys pass

Implement Workplace and its tests together in phases 1–5. Run focused checks as each component becomes available. Once the system is assembled, use this development loop:

1. Inventory every new or modified journey, including affected Services tests. Pin the VM images, runner and plans for each attempt.
2. Run the integrated journeys on a fresh disposable Services + Workplace installation. Use separate disposable runs where a journey requires a different profile, build or custody arrangement.
3. Diagnose failures, fix the responsible component, rebuild affected images and rerun focused cases. Keep the original assertions and independent witnesses. Never replay uncertain writes.
4. Rerun each complete affected suite from a clean start on its final pinned inputs. Verify screenshots and shutdown. Finish only when every required journey passes; a blocked or skipped case is not a pass. Do not combine partial attempts or count these development runs as release qualification.

Plan **22 journeys** using the [shared journey framework](../qualification/journey_core/README.md). Report each assertion separately. Start with access, lifecycle, isolation, PLANKA and Matrix.

| Suite | Journeys | Scope |
| --- | ---: | --- |
| Workplace | 5 | Access, lifecycle, isolation, persistence and agent operation |
| Native clients | 15 | One per integration above, with independent readback, attribution and denial checks |
| Collaboration | 2 | Human to Worklane and Worklane to Worklane |

The key checks across these journeys are:

1. Sign in two people through SSH. Verify first-login provisioning, isolation, aggregate quotas and revocation, including an already connected session.
2. Disconnect, reboot and replace a container. Verify lane identity, files and device state survive; stopped lanes stay stopped. Verify unattended work without a desktop.
3. Have a human assign Research a card. Independently verify in PLANKA that two processes using Research credentials act as Research, not Alice. Deny an unrelated lane, then revoke Research’s membership and verify denial again.
4. Exercise native clients deterministically before adding model-driven tests. Verify account-bound provider access without exposing durable credentials to lanes.
5. Confirm application access over the private link, denial of infrastructure access and continued Services operation with Workplace offline.

### Screenshots and review

For a review run, plan a deliberate, safe screenshot checkpoint for each journey: a TUIOS view or the human application showing the result. Keep full-resolution originals in a private, run-specific gallery. Verify each PNG and record its journey, dimensions and SHA-256. Never capture sign-in, secrets, raw transcripts or automatic failure screens. If there is no safe view, report the gap. Report screenshot coverage separately from behavioral results.

### Services tests to oversee during this phase

The Workplace lead will oversee the following runs directly, check their prerequisites and independently review the results, denials, safe screenshots and cleanup. Report what actually ran, including failures and blockers. Keep these results separate from the 22 above and from historical Services scores.

- [OpenBao](../qualification/docs/openbao-journey-plan.md): verify private Web SSO, browser-assisted native CLI SSO and independent workload authorization against the same group policy. Check access removal and token revocation. Require authorized independent custody and unseal; report blocked if unavailable. Only a safe synthetic version-history view may be captured, never values or CLI output.
- [SearXNG](../qualification/journeys/searxng/REAL-SEARCH.md): keep the [offline fixture](../qualification/journeys/searxng/README.md) distinct from real upstream search. Verify authenticated HTML and JSON results against fresh upstream traffic, outsider denial and the full-resolution results screenshot. Report any authorized specialty searches separately; configured engines are not proof of successful queries.

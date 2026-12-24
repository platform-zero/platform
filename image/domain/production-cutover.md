# Datamancy production cutover proposal — not approved or live

Qualification, authorization to publish, and verified access are separate gates. Do not use `serve.py --publish`, qualification DNS leases, a qualifier disk, or the ClientHello registration relay as the production service. No production DNS or listener has been changed by preparing this document.

## Exact proposed DNS and ingress

Add these 23 explicit **DNS-only A** records, each with value `125.253.33.105` and TTL **120 seconds**. Abort if an exact name is occupied, if the origin has changed, or if any of the seven pre-existing records differs from the reviewed baseline. Do not modify or replace records. No AAAA or proxying is proposed.

| Owner | Owner | Owner |
|---|---|---|
| `api.matrix.datamancy.net` | `auth.datamancy.net` | `chat.datamancy.net` |
| `donetick.datamancy.net` | `element.datamancy.net` | `erp.datamancy.net` |
| `files.datamancy.net` | `firefly.datamancy.net` | `firefly-importer.datamancy.net` |
| `forgejo.datamancy.net` | `groupware.datamancy.net` | `home.datamancy.net` |
| `jellyfin.datamancy.net` | `keycloak-auth.datamancy.net` | `matrix.datamancy.net` |
| `matrix-auth.datamancy.net` | `matrix-rtc.datamancy.net` | `notebooks.datamancy.net` |
| `office.datamancy.net` | `planka.datamancy.net` | `social.datamancy.net` |
| `websearch.datamancy.net` | `wiki.datamancy.net` | |

Preserve the existing proxied apex and wildcard A records, the DNS-only `mail` A, the apex MX/TXT, `_dmarc` TXT, and `mail._domainkey` TXT. `donetick-native` is a separate qualification, not a production route. The release allowlist must match this record set; its leaf already covers the nested `api.matrix` name.

Proposed: TCP **443 only** at `125.253.33.105` to `192.168.0.11:443` (`br0`), then a byte-forwarding listener to guest 8443 with TLS terminated in the guest. The outer route and firewall must retain the original peer. Admit only approved, named source IPv4 addresses at the host (and at the router where supported). No allowlisting `192.168.0.1`, no sharing a rewriting router as a source, no Cloudflare proxy and no port 80, UDP, wildcard bind or IPv6 listener. The independent off-LAN client must originate from one admitted address and use ordinary system DNS and TLS. If LAN clients cannot retain their source through the existing router or have no approved ordinary routed path, LAN access is not ready; changes to LAN DNS or routes require a separate exact proposal. LAN reflection never counts as off-LAN. **No production source IPs have been supplied or approved yet.** Do not substitute all Internet addresses.

Public identity is `https://auth.datamancy.net/realms/p0v3/`; retain the exact issuer and application callback allowlist, and deny admin and master routes at the public edge. Keep `qbittorrent`, `decisions`, `kopia`, `grafana`, `prometheus`, SMTP/IMAP, console/QMP, native setup surfaces and operator endpoints private. `matrix-rtc` is HTTPS signaling only. UDP media/ICE stays on explicitly private links; an off-LAN HTTPS check does not imply off-LAN audio or video. Review private administration and mailbox access before onboarding. Do not use the zone-wide gateway cookie with untrusted sibling origins.

## Before any cutover

1. Pin the immutable root image independently of the file. Require one clean 32/32 SSO result from each of ten consecutive fresh sites on that pin in one invocation, with per-case transport and no outstanding temporary leases. `python3 -B image/domain/release_receipt.py IMAGE RESULT_JSON --sha256 PIN` checks image bytes and receipt structure without changing DNS or starting a VM. Independently review the underlying evidence; a structurally valid JSON file alone is not proof. `FULLSSO13` requires the disposable `labowner` roster; that is **not** an acceptable production commissioning mode. The separate `OWNER1` path remains subject to [whole-package and image admission](README.md#operator-package-review-not-an-admitted-release). The final image must allow a separate operator-only commissioning policy, render the actual operator identity without seeding test actors or data, and retain the same application/auth configuration demonstrated by qualification. Qualify the final image anew if it changes. Do not promote or scrub a disposable disk as a substitute.
2. Prepare a distinct durable `P0SITE` disk and firmware variables in an owner-only deployment directory, planned on `/mnt/stack`. After evidence review, `python3 -B image/domain/prepare_storage.py IMAGE RESULT_JSON NEW_SITE_DIR --sha256 PIN --recovery-store RECOVERY_STORE` can reserve a fresh 160 GiB raw disk (178 GiB free-space gate **plus** space for the OS at full virtual size), copy the pinned release to a private writable `system.qcow2`, copy independent firmware variables, and bind its UUID to a new age recipient. The pre-existing, owner-only recovery store is separate from the deployment and archive directories; only the public binding is in the deployment directory. Preparation requires an owned, single-link read-only image and exactly one admitted operator package for that image in the release lock. **An empty lock blocks storage preparation even with a passed pair.** The tool records the matched package digest and refuses reuse. It syncs the disk, firmware, recovery claim and directories before atomically linking the **uncommissioned** storage receipt. An interrupted directory without that receipt is not bootable. After a sync error inspect the claim and receipt before any action; do not repeat preparation. This command does not boot, enroll, or publish a service. Size cold backup and restore on a separate volume. Lock the actual site disk against another writer. Pin the read-only QCOW2 template; boot only the separate writable `system.qcow2` recorded in the schema-2 storage receipt. Its initial digest must equal the pinned template; installed writes change it. Track subsequent package changes separately. Deploy under a dedicated supervised unit, never the temporary guest runner. Prove restart on the same disk, a clean ACPI stop, and fail-closed ingress while the site is not healthy. Keep private operator console and verification mail paths off publicly routable interfaces.
3. Use the managed host-only Let's Encrypt DNS-01 lineage and its systemd timer. Keep DNS credentials and the ACME account outside the VM and any logs. Deliver only the validated leaf/key through the dedicated runtime link; verify the chain, exact SANs, matching key and public issuer routes before opening ingress, and verify the replacement leaf after reload. Initial timer success is not proof of a future unattended renewal; test the reload path and alert on failure or approaching expiry.
4. At the trusted local console, obtain the new operator's initial Keycloak password via `owner-access keycloak` to a new mode-0400 file. Use only a private out-of-band handoff. Retrieve the real verification message through private mail. The operator must change the initial password, enroll TOTP and store recovery material privately. Do not copy qualification session state, users or credentials to the production site; do not leave bootstrap credential files on the host or pass passwords in arguments. Verify both the ordinary member route and denied access to private endpoints without requiring a lab trust anchor.
5. Record a clean encrypted backup of the stopped whole site disk and an independent restore rehearsal using the exact matching root release, per-site recovery binding and age identity in separate custody. Keep the original disk offline while booting a restored copy of the same identity. Follow [cold recovery](../cold-recovery.md). Do not snapshot or upgrade this disk with unverified application compatibility.
6. Present the final image pin and receipts, approved source IPv4 list and verifier network, reviewed host/router rule, owner onboarding and recovery arrangements for explicit operator approval. Only then start the external listener and publish the exact records above. Store exact provider record IDs and an ownership marker for rollback; never use overwrite/upsert. Verify DNS, TLS, Keycloak sign-in/redirects, real app actions, and readback after restart from the intended networks. Retain a separate off-LAN receipt if Internet access is intended.

## Current commissioning boundary

Do not drop the `FULLSSO13` guard to get a boot. The reviewed lab bundle has
95 account entries in its rendered-realm template and has initializers and
application inputs tied to the disposable cases (including the DoneTick actor
initializer). Its unused base realm or site mail templates are **not** a
validated operator-only profile. The separate `OWNER1` selector uses a complete
compiler projection. Before admitting a release, review each dependent initializer
and prove that it creates only the intended operator, never the case actors or test
fixtures, and preserves the exact issuer, callbacks and private-service
boundaries. Qualify the same root bytes on ten consecutive fresh disposable sites with the
external `qualification.tar` and the qualification-only preparation override.
Record the archive digest with the evidence; the image pin covers its expected
digest. Never attach the archive, inject observer units or override preparation
on an operator launch. Do not migrate, edit or promote either lab disk. A
successful lab series does not replace a separate `OWNER1` rehearsal.

The selector must bind the chosen mode to the original commissioning claim;
reboot and cold restore must re-use it, not consult a new command-line choice.
In the operator branch, verify the single commissioned Keycloak subject and
its private verification mailbox before first login. Keep service-only mail
and OIDC clients, but no disposable people, message seeds or shared-password
fallback. In particular, Home Assistant needs its owner binding and stable
Caddy `/32` but none of the phone/Web dashboards or automations; Jellyfin must
not load the full-case media marker or libraries; DoneTick must create only
the owner with signup disabled afterward; ERP must wait for actual operator
company settings instead of using the disposable workshop. Recheck the
operator-only routes and services, including no qBittorrent test peer. These
are remaining implementation and acceptance checks, not proof that the
current bundle can commission production.

### Check application grants separately from issuer login

The reviewed `OWNER1` projection preserves the original human's `/operators` and `/users` memberships. It does **not** assign every application role to that account. In the inspected `640c9d0a…` package:

- Forgejo's OIDC source requires `developers` (`GuestForgejoAuth.kt`). The separately initialized local `p0v3-bootstrap` administrator is not an issuer membership or a substitute for owner SSO.
- Private Grafana requires `grafana-editors` or `grafana-viewers` with strict role mapping (`GuestGrafanaAuth.kt`). Access to the private network alone does not supply either grant.

On 17 December 2026 `owner-trial9` confirmed both denials on a new synthetic `OWNER1` installation of `6d64414e…`. All 16 pre-login checks passed. After private verification, password change, sign-out and fresh TOTP login, Chromium completed S256 OIDC callbacks with the same issuer session and no further password submissions. Grafana returned 401 for `/api/user` and issued no `grafana_session`. Forgejo showed “Account is suspended” and redirected settings to login. Both routes were witnessed over TLS. Shutdown, disk inventory and telemetry passed. Private result SHA-256: `e6c68e0535bfc9ffce40db098e37ffade8ddb50d95643ea5579944033d31da16`.

The operator subsequently approved Forgejo Developer and Grafana Editor for new `OWNER1` installations. Package `d81f61d9f2c7f6a955b85ac790934e74668d0f0e2d7330d1df754fff4375c16c` changes only the operator realm and its projection manifest among the 722 package entries. The guest checker also changed to pin the revised projection and require exactly the two additional memberships. The lab roster did not change.

On 17 December 2026 `owner-trial11` verified private rehearsal image `4e0fe26ef5462a1e3b7be9e094e58372295f296af1ddc7c483683eb438bb54cc`. All 16 pre-login checks passed, including the exact four Keycloak groups. After enrollment, sign-out and fresh password/TOTP login, Chromium used the same issuer subject for both apps. Grafana reported one organization role, `Editor`, and no server administration. Forgejo showed the original subject in settings, opened the repository creation form without submitting it, and denied `/admin`. The test required an explicit completion marker after sign-out; do not count trial 10, whose diagnostic exit code could wrap to zero. Clean disk and telemetry checks passed. Result SHA-256: `3b86f45a1049c784ea03739b9efa265566f564c222218fe6e1edc87cd6c26d6d`.

This does not update existing accounts or qualify the revised image. Earlier image replay, notebook restoration and 32/32 private results remain evidence for the previous bytes only.

## Rollback

1. Withdraw the new ingress first: close existing relay connections, stop the production listener, and remove only newly created forwarding/firewall rules (restore saved definitions if an approved rule was changed). Do not remove unrelated 443 rules. Check the public socket is no longer reachable from the independent verifier.
2. For each approved exact A addition, delete only if the current ID, owner, value, TTL, DNS-only state, and ownership marker match the recorded creation. Escalate conflicts rather than deleting a replacement. Confirm the seven original records and no owned leftovers through the provider and authoritative servers; caches may retain answers until TTL expiration. A rollback does not cancel certificate renewal or remove the independently managed mail records.
3. Shut down the production VM via ACPI, wait for QEMU release and verify the site disk is clean. Preserve site storage, existing snapshots and the approval/evidence; do not wipe or roll back application databases ad hoc. If recovery is required, restore into a new disk using the compatible pinned release and same identity while keeping the original offline. Reopen access only after re-verification and any approval necessary for changed exposure.

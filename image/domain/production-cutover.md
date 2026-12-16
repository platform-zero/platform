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

1. Pin the immutable root image independently of the file. Require one clean 32/32 SSO result from each of two fresh sites on that pin, with per-case transport and no outstanding temporary leases. `python3 -B image/domain/release_receipt.py IMAGE RESULT_JSON --sha256 PIN` checks image bytes and receipt structure without changing DNS or starting a VM. Independently review the underlying evidence; a structurally valid JSON file alone is not proof. `FULLSSO13` requires the disposable `labowner` roster; that is **not** an acceptable production commissioning mode. The separate `OWNER1` path remains subject to [whole-package and image admission](README.md#operator-package-review-not-an-admitted-release). The final image must allow a separate operator-only commissioning policy, render the actual operator identity without seeding test actors or data, and retain the same application/auth configuration demonstrated by qualification. Qualify the final image anew if it changes. Do not promote or scrub a disposable disk as a substitute.
2. Prepare a distinct durable `P0SITE` disk and firmware variables in an owner-only deployment directory, planned on `/mnt/stack`. After evidence review, `python3 -B image/domain/prepare_storage.py IMAGE RESULT_JSON NEW_SITE_DIR --sha256 PIN --recovery-store RECOVERY_STORE` can reserve a fresh 160 GiB raw disk (178 GiB free-space gate), copy independent firmware variables, and bind its UUID to a new age recipient. The pre-existing, owner-only recovery store is separate from the deployment and archive directories; only the public binding is in the deployment directory. Preparation requires an owned, single-link read-only image and exactly one admitted operator package for that image in the release lock. **An empty lock blocks storage preparation even with a passed pair.** The tool records the matched package digest and refuses reuse. It syncs the disk, firmware, recovery claim and directories before atomically linking the **uncommissioned** storage receipt. An interrupted directory without that receipt is not bootable. After a sync error inspect the claim and receipt before any action; do not repeat preparation. This command does not boot, enroll, or publish a service. Size cold backup and restore on a separate volume. Lock the actual site disk against another writer. Pin the read-only QCOW2 and deploy under a dedicated supervised unit, never the temporary guest runner. Prove restart on the same disk, a clean ACPI stop, and fail-closed ingress while the site is not healthy. Keep private operator console and verification mail paths off publicly routable interfaces.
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
boundaries. Retain the lab mode for the two fresh qualifying sites on the same
root bytes. Do not migrate, edit or promote either of those site disks.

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

## Rollback

1. Withdraw the new ingress first: close existing relay connections, stop the production listener, and remove only newly created forwarding/firewall rules (restore saved definitions if an approved rule was changed). Do not remove unrelated 443 rules. Check the public socket is no longer reachable from the independent verifier.
2. For each approved exact A addition, delete only if the current ID, owner, value, TTL, DNS-only state, and ownership marker match the recorded creation. Escalate conflicts rather than deleting a replacement. Confirm the seven original records and no owned leftovers through the provider and authoritative servers; caches may retain answers until TTL expiration. A rollback does not cancel certificate renewal or remove the independently managed mail records.
3. Shut down the production VM via ACPI, wait for QEMU release and verify the site disk is clean. Preserve site storage, existing snapshots and the approval/evidence; do not wipe or roll back application databases ad hoc. If recovery is required, restore into a new disk using the compatible pinned release and same identity while keeping the original offline. Reopen access only after re-verification and any approval necessary for changed exposure.

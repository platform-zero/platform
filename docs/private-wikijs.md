# Wiki.js member handbook

The selected service is **Wiki.js 2.5.317**, at `https://wiki.p0.home.arpa/`. It is a shared handbook, not a portal. `release/p0-canonical-full.json` selects `v3/wikijs/r1` and `v3/mariadb/r3`. It does not select BookStack, Huly, Portal, or an apex redirect to Portal. The earlier fragments and qualification receipts are historical, not current defaults. JupyterHub still uses the existing `huly-caddy-adapted.oci` **only as an unprivileged Caddy binary** for `hub`; do not drop this shared dependency or grant the hub new capabilities. There is no Huly daemon, CockroachDB, or Elasticsearch in the rendered appliance. MariaDB remains for Seafile and ERPNext.

## Build and first use

Fetch the unmodified upstream linux/amd64 image using the fragment's digest, not a moving tag:

```sh
python3 image/acquire-upstream-oci.py graph/resources/fragments/v3/wikijs/r1/upstream-image.json "$oci_dir" wikijs
```

Build the usual [canonical bundle/image](../image/README.md). The [fragment](../graph/resources/fragments/v3/wikijs/r1/fragment.yaml) uses the existing private PostgreSQL server, not a new SQL service. P0SITE generates distinct wiki database, setup-admin and client credentials. On a fresh site the journaled database initializer creates the database and its roles. The migration identity runs the stock setup wizard on loopback, submits `/finalize` **once**, and applies the native handbook policy. The last initializer grants the serving role DML and `TRUNCATE` on the derived `pageTree` alone for the stock tree rebuild, and disables the migration login. Neither the PostgreSQL administrator nor the setup-admin password is supplied to the serving process.

P0SITE retains PostgreSQL, Wiki.js's data directory, the original identities, keys and initializer receipts. The daemon has no setup wizard; missing original settings are not an invitation to reinstall. Caddy also blocks `/finalize`. It presents the site's internal-CA certificate to members, keeps the HTTP authority `wiki.p0.home.arpa`, and verifies the wiki upstream with a separate CA and the TLS name `wikijs`. Database TLS verifies `postgres`. Keep an old site's **matching original release and encrypted backup**. No migration of Huly/BookStack content, ACLs or attachments is implemented; do not attach an existing site expecting an upgrade or remove its volumes.

## Access and content

The `Member sign-in` strategy uses the pinned image's Passport implementation, a confidential `wikijs` client, original state, S256, one exact callback and the private issuer. Its verified HTTPS UserInfo response must have an original subject, a verified email and membership in the `users` group. It does not grant Wiki.js administration based on Keycloak group names. For a disposable owner needing verification, use genuine private delivery on a fresh V2 site; V1 does not mark email verified. The local setup administrator is separate from a member.

First member sign-in enrolls a native editor. The editor group can read and write the home page and `handbook` tree; it has no site administration, page deletion or script-edit permission. Anonymous guests have no page grants. Built-in database search and the visual editor are enabled. Offline English labels come from [wiki-localization at 6ec19b8](https://github.com/Requarks/wiki-localization/blob/6ec19b85125bcc6b97b4ac1de0fbf7a048a7c6fc/en.json), with the upstream license next to `wikijs-en.json`. The labels are imported at first use rather than fetched or overwritten on reboot.

## Qualification boundary

A disposable, network-isolated **component** run used the pinned Wiki.js and PostgreSQL artifacts. It observed genuine setup, runtime health with the serving credential, and a certificate-verified Wiki.js login start pointing to the private issuer with state, S256, `openid` and the exact callback. It did not sign a member in, create a page, run the whole VM, reboot, or restore. The offline auth controls (`node --test image/tests/test-wikijs-auth.cjs`) check projection/denial, not a live Keycloak session.

The 40-entry selection rendered 47 OCI archives, 115 services, 52 initializers and 39 HTTPS hosts. All 254 input bindings matched their declared consumers; the RSS token ledger remains post-enrollment. The pre-roster local UEFI QCOW2 has SHA-256 `b80d1e93294ec67b0c235008b50c6005e172ef92402da9132e3928c475a94de9` and passed `qemu-img check`. This is an image construction result, not a boot result.

The [Wiki.js Playwright implementation and fresh-site home-page policy](../qualification/docs/appliance-wikijs.md) now have isolated browser controls and a roster-capable image. Neither is a VM pass. The release gate still needs a fresh appliance browser case: one ordinary member writes a procedure once; another finds it **without a link** and edits it; a separately signed-in nonmember cannot discover or open it by URL. Re-read the original page, revision, identities and ACLs after no-policy reboot and an independently decrypted restore. Do not count setup, an issuer redirect, a service health check, or historical browser results as this journey.

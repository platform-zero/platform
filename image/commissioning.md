# Commission the first private-site owner

The common root does not contain a human identity or usable credential. If `bundle/site-policy.list` is nonempty, the full target waits for an explicit local policy; the standalone PostgreSQL/Forgejo selection does not need one. The site operator chooses **one login, one email address, the Planka notice, and whether to run qBittorrent with its legal notice acknowledged**. No SMTP delivery, email verification, public route or web terms acceptance is inferred. If the full graph selects qBittorrent and the operator does not acknowledge its notice, preparation refuses before claiming the disk. These choices are not an approval/qualification gate from a host controller.

**Planned host provisioning step:** At first start of a fresh site, before guest boot, bind the new site to its own public backup recipient as described in [cold site recovery](cold-recovery.md#planned-recovery-key-at-first-site-start). This is not an image-build step or a guest initializer. The private recovery key does not belong in the commissioning policy, firmware arguments or `P0SITE`.

On the trusted build/operator host (use actual operator choices, not example production accounts):

```sh
umask 077
# Only pass --accept-qbittorrent-notice if the operator has reviewed the native notice and agrees to run it.
image/build-profile.sh policy --owner-login "$login" --owner-email "$email" \
    --planka-notice "$notice" --accept-qbittorrent-notice --smbios "$private_dir/first-boot.arg"
# Append this single argument to a private no-NIC QEMU boot of a writable installation copy of the pinned QCOW2 and blank ext4 P0SITE:
#   -smbios "$(<"$private_dir/first-boot.arg")"
```

**Remembering the qBittorrent notice.** To apply a reviewed decision automatically on future fresh stacks for this operator, run `python3 image/qbt_notice.py --remember-acceptance` once. `build-profile.sh policy` and the full-image commissioning witness then use the saved acknowledgement without the acceptance flag. With no saved or explicit acceptance the default is still **not accepted**. Override a saved decision for one policy with `--decline-qbittorrent-notice`, or revoke it for future stacks by deleting `${XDG_CONFIG_HOME:-$HOME/.config}/p0/qbittorrent-notice`. Ordinary restarts use the original site policy. This does not change an existing site, other operators, Planka terms, networking, or enable the disposable peer.

**Reviewed qBittorrent versions.** The 5.3.0 decision stays at `qbittorrent-notice`. To record acknowledgment of the unchanged notice for 5.3.1 separately, run `python3 image/qbt_notice.py --remember-acceptance --version 5.3.1`. It writes `qbittorrent-notice-5.3.1` in the same operator configuration directory. The existing default remains 5.3.0; a record for either version does not acknowledge the other or any future version.

### Operator-only SSO

`--operator-only-sso` requests `P0-COMMISSION-OWNER1`, not V2 or a reduced
`FULLSSO13` roster. It requires a fresh site, `--private-owner-mail`, a distinct
4–20 character lowercase alphanumeric login starting with a letter, its exact
`LOGIN@p0.invalid` mailbox, the site's own Planka notice and an explicit
qBittorrent notice decision. A graph requiring qBittorrent refuses commissioning
if the operator declines. Do not accept on someone else's behalf.

Only an [admitted operator image](domain/README.md#operator-package-review-not-an-admitted-release)
can select these templates. The original claim selects the same profile on return;
missing or inconsistent claims, checker, template members or secret slots require
inspection and restoration, not fallback or enrollment. One original issuer subject
owns the application bindings. The verification mailbox, verification sender and
SOGo drafts account have separate credentials and rights. ERP setup is deliberately
pending real company details. A disposable site cannot be converted to this mode.

On a new `OWNER1` site the owner's exact memberships are `/operators`, `/users`,
`/developers` (Forgejo) and `/grafana-editors` (Grafana Editor). Neither application
requires an administrator grant. This is an initial issuer import, not a group
update for existing installations. Do not reimport the realm on return. The
ordinary two-group commissioning readback is not an `OWNER1` acceptance check;
verify all four memberships and the original subject before enrollment.

### Other fresh-site profiles

**Optional private verification mail (fresh full site only).** `--private-owner-mail` requests a V2 record with `owner-mail=private-delivery`. It requires the commissioned address to be `LOGIN@p0.invalid` and the login to differ from `p0verify`. The default V1 record selects no mailbox, regardless of the address or notice text. This is not a migration switch for an existing site.

On a V2 site, Keycloak still imports the owner with `emailVerified=false`. It submits the native verification message over authenticated TLS to `mail:2465` on a private Keycloak/mail network. Stalwart does not accept `p0.invalid` as a managed domain. Instead one exact envelope mapping delivers mail from `p0verify@p0.home.arpa` to `LOGIN@p0.invalid` into `LOGIN@p0.home.arpa` on the existing mail domain. It does not rewrite the owner's Keycloak profile or message headers. SMTP requires authentication and a matching sender; relaying remains off. IMAPS at `mail:2993` uses the site's mail CA. `owner-access mail` returns the **mailbox reader** login and original password only; it cannot export the SMTP sender or recovery administrator. This does not add a public endpoint.

**Disposable local mail (`LOCALMAIL1`, scoped [mailserver selection](../release/p0-qual-mailserver.json) only).** `--sogo-local-delivery` commissions three ordinary identities distinct from the owner. Alice alone may submit mail, Bob may receive it, and the outsider has a separate private mailbox. The existing authenticated SMTPS listener requires a matching sender and refuses external relay; no SMTP or IMAP port is forwarded to the client. This policy cannot be combined with `--private-owner-mail` or applied to an existing draft site. `--sogo-private-drafts` remains a separate policy with no send grant.

**Optional handbook roster (V3, fresh Wiki.js selection only).** Add `--private-owner-mail --wiki-roster MEMBER_A MEMBER_B NONMEMBER` to the policy command. The three additional logins must be distinct from one another, the owner and the verification sender. V3 adds no owner role to them: the first two are in `/users`, the third has no groups, and all three start unverified. Each receives verification at its own `LOGIN@p0.home.arpa` with a read-only IMAPS credential separate from its temporary Keycloak password. At a trusted root console, `owner-access wiki-ROLE-password` and `owner-access wiki-ROLE-reader` take the same protected new-file argument described below (`ROLE` is `member-a`, `member-b` or `nonmember`). No additional mailbox alias, sender, relay permission or administrative verification is required. Neither V1 nor V2 acquires a roster on reboot. Do not use V3 to modify an existing site.

**Generated DoneTick direct roster.** On a fresh `stack-direct.json` qualification image, use `--donetick-native-roster ASSIGNEE VISITOR` without `--private-owner-mail`. `CHORENATIVE1` enrolls only native accounts and cannot be interchanged with the mail-backed `CHORE1` record. On the generated SSO image, `CHORE1` binds the issuer subjects during the isolated signup step; the serving app disables password login.

**Original DoneTick roster (fresh scoped CHORE1 image only).** `--private-owner-mail --donetick-roster ASSIGNEE VISITOR` provisions separate issuer, mailbox and native credentials. Both actors have `/users` for the browser gateway; each starts in a different native circle from the owner. The policy grants no circle membership or task assignment. Only the isolated first-use initializer enables signup, and it never replays an attempted enrollment. `owner-access chore-ROLE-KIND` uses the protected new-file handoff below (`ROLE` is `assignee` or `visitor`; `KIND` is `issuer`, `mailbox` or `native`). See the [scoped journey and Android limitation](../qualification/journeys/donetick/README.md).

**Optional ERPNext workshop (fresh scoped ERP1 image only).** `--private-owner-mail --erp-roster RESTRICTED` commissions a disposable **Private Workshop** company (US, USD, current calendar fiscal year) with ERPNext's stock setup wizard inside the original site initializer. There is no demo data or additional wizard user. It refuses existing companies/setup, does not run on restore, and does not grant update rights to the ledger operator. The restricted user gets Desk access but no Customer access. Not a production accounting configuration. See [Customer journey](../qualification/journeys/erpnext/README.md).

**Optional offline search roster (fresh scoped SearXNG image only).** `--private-owner-mail --search-roster READER EXCLUDED` commissions distinct, initially unverified issuer users with separate private verification mailboxes. The reader alone gets `/agents`; the excluded user has no groups. The existing `websearch` group policy and private engine are unchanged. The default site has neither fixture user. `owner-access search-ROLE-issuer` and `search-ROLE-mailbox` accept protected new output files (`ROLE` is `reader` or `excluded`). Do not use this option on an existing site.

**Seafile roster policy under development (V4; not in a qualified release).** The host encoder and guest parser recognize `--private-owner-mail --seafile-roster READER OUTSIDER` as a separate fresh-site choice, mutually exclusive with the handbook roster. A capable compiler selection (private Seafile r2, Caddy r3, auth gateway r1, issuer and private mail) emits the six `site-seafile-templates` inputs together. Older bundles cannot be opted in by changing policy. Do not manufacture this directory or modify an existing site. The existing Seafile one-shot commissions three distinct active nonstaff native accounts with no library grants; it refuses pre-existing accounts and never resets a password. Only the files host's existing GROUP matcher additionally accepts `files-web`. The two additional issuer identities receive that group only, **not** `/users` (which would also admit handbook membership), `operators` or `admins`. Each has independent `seafile-ROLE-issuer`, `seafile-ROLE-mailbox` and `seafile-ROLE-native` credential slots; an unrecognized role or unavailable original credential is refused. Compilation and offline RPC/renderer controls do not establish native initialization, mail/SSO, browser behavior or cold recovery. The optional [Seafile Playwright journey](../qualification/journeys/seafile/README.md) exercises first-use login and private file sharing on a fresh scoped VM. It is not a deployment step or a cold-recovery check.

The SMBIOS record is nonsecret but contains personal site choices, visible to the hypervisor. Never put a password, PEM, API token, arbitrary script or other secret in it. Omit the argument after the first successful claim. The guest stores and verifies its original private `commission.policy` and claim on the site disk. The same record may be presented again; a changed owner, edited notice, lost record, symlink or partial commissioning is refused. To commission at a trusted root console instead, omit `--smbios`, transfer the **raw** record privately, and after the blank site's first prepare attempt run `/usr/libexec/p0/site-commission enroll /var/lib/p0 < RECORD`. Then reboot. Do not write guest scripts/env files or prepopulate the RSS ledger.

First boot on the commissioned disk generates the same original UUID for the Keycloak user's ID and downstream OIDC subject bindings. It generates separate service-local passwords; qBittorrent's native salted PBKDF2 setting and Caddy's bcrypt gate are different verifiers of the **same** grant. Files readable only by one service retain that UID. Caddy gets separately permissioned copies where required; CA private keys never go to the proxy. Planka leaves terms acceptance to the human in the native UI. Normal rotation, account recovery and MFA enrollment are **native** actions, not re-running first boot.

For the original human password, a trusted root operator can run `/usr/libexec/p0/owner-access SERVICE /root/PRIVATE_DIR/NEW_FILE` where the destination directory is root-owned mode `0700`. Supported local credentials: `keycloak`, `donetick`, `erpnext`, `mastodon`, `planka`, `qbittorrent`, `seafile`, and `mail` only for the opted-in private owner mailbox. The helper writes `login=` and `initial-password=` to a new `0400` file, never to stdout, and does not reset a rotated credential or assert the app is ready. Deliver it over a private channel. Keycloak requires native password change and TOTP enrollment at `https://auth.p0.home.arpa/realms/p0v3/account/`. BookStack/Firefly use the commissioned OIDC identity. No host port is automatically published; private reachability and trusting the appropriate site CA at a client are separate from claiming the site.

An initializer's attempted/completed markers record native effects. Never erase them or spend a second native write after an uncertain result. Back up and restore **all** of the unmounted `P0SITE` using the authenticated cold-site tool, including policy, claims, keys, render slots, original inputs, OCI store, application volumes and initializer state. A replacement root with a different plan is not implicit migration.

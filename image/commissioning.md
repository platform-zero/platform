# Commission the first private-site owner

The common root does not contain a human identity or usable credential. If `bundle/site-policy.list` is nonempty, the full target waits for an explicit local policy; the standalone PostgreSQL/Forgejo selection does not need one. The site operator chooses **one login, one email address, the Planka notice, and whether to run qBittorrent with its legal notice acknowledged**. No SMTP delivery, email verification, public route or web terms acceptance is inferred. If the full graph selects qBittorrent and the operator does not acknowledge its notice, preparation refuses before claiming the disk. These choices are not an approval/qualification gate from a host controller.

On the trusted build/operator host (use actual operator choices, not example production accounts):

```sh
umask 077
# Only pass --accept-qbittorrent-notice if the operator has reviewed the native notice and agrees to run it.
image/build-profile.sh policy --owner-login "$login" --owner-email "$email" \
    --planka-notice "$notice" --accept-qbittorrent-notice --smbios "$private_dir/first-boot.arg"
# Append this single argument to a private no-NIC QEMU boot of the read-only QCOW2 and blank ext4 P0SITE:
#   -smbios "$(<"$private_dir/first-boot.arg")"
```

**Optional private verification mail (fresh full site only).** `--private-owner-mail` requests a V2 record with `owner-mail=private-delivery`. It requires the commissioned address to be `LOGIN@p0.invalid` and the login to differ from `p0verify`. The default V1 record selects no mailbox, regardless of the address or notice text. This is not a migration switch for an existing site.

On a V2 site, Keycloak still imports the owner with `emailVerified=false`. It submits the native verification message over authenticated TLS to `mail:2465` on a private Keycloak/mail network. Stalwart does not accept `p0.invalid` as a managed domain. Instead one exact envelope mapping delivers mail from `p0verify@p0.home.arpa` to `LOGIN@p0.invalid` into `LOGIN@p0.home.arpa` on the existing mail domain. It does not rewrite the owner's Keycloak profile or message headers. SMTP requires authentication and a matching sender; relaying remains off. IMAPS at `mail:2993` uses the site's mail CA. `owner-access mail` returns the **mailbox reader** login and original password only; it cannot export the SMTP sender or recovery administrator. This does not add a public endpoint.

The SMBIOS record is nonsecret but contains personal site choices, visible to the hypervisor. Never put a password, PEM, API token, arbitrary script or other secret in it. Omit the argument after the first successful claim. The guest stores and verifies its original private `commission.policy` and claim on the site disk. The same record may be presented again; a changed owner, edited notice, lost record, symlink or partial commissioning is refused. To commission at a trusted root console instead, omit `--smbios`, transfer the **raw** record privately, and after the blank site's first prepare attempt run `/usr/libexec/p0/site-commission enroll /var/lib/p0 < RECORD`. Then reboot. Do not write guest scripts/env files or prepopulate the RSS ledger.

First boot on the commissioned disk generates the same original UUID for the Keycloak user's ID and downstream OIDC subject bindings. It generates separate service-local passwords; qBittorrent's native salted PBKDF2 setting and Caddy's bcrypt gate are different verifiers of the **same** grant. Files readable only by one service retain that UID. Caddy gets separately permissioned copies where required; CA private keys never go to the proxy. Planka leaves terms acceptance to the human in the native UI. Normal rotation, account recovery and MFA enrollment are **native** actions, not re-running first boot.

For the original human password, a trusted root operator can run `/usr/libexec/p0/owner-access SERVICE /root/PRIVATE_DIR/NEW_FILE` where the destination directory is root-owned mode `0700`. Supported local credentials: `keycloak`, `donetick`, `erpnext`, `mastodon`, `planka`, `qbittorrent`, `seafile`, and `mail` only for the opted-in private owner mailbox. The helper writes `login=` and `initial-password=` to a new `0400` file, never to stdout, and does not reset a rotated credential or assert the app is ready. Deliver it over a private channel. Keycloak requires native password change and TOTP enrollment at `https://auth.p0.home.arpa/realms/p0v3/account/`. BookStack/Firefly use the commissioned OIDC identity. No host port is automatically published; private reachability and trusting the appropriate site CA at a client are separate from claiming the site.

An initializer's attempted/completed markers record native effects. Never erase them or spend a second native write after an uncertain result. Back up and restore **all** of the unmounted `P0SITE` using the authenticated cold-site tool, including policy, claims, keys, render slots, original inputs, OCI store, application volumes and initializer state. A replacement root with a different plan is not implicit migration.

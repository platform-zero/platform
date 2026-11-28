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

The SMBIOS record is nonsecret but contains personal site choices, visible to the hypervisor. Never put a password, PEM, API token, arbitrary script or other secret in it. Omit the argument after the first successful claim. The guest stores and verifies its original private `commission.policy` and claim on the site disk. The same record may be presented again; a changed owner, edited notice, lost record, symlink or partial commissioning is refused. To commission at a trusted root console instead, omit `--smbios`, transfer the **raw** record privately, and after the blank site's first prepare attempt run `/usr/libexec/p0/site-commission enroll /var/lib/p0 < RECORD`. Then reboot. Do not write guest scripts/env files or prepopulate the RSS ledger.

First boot on the commissioned disk generates the same original UUID for the Keycloak user's ID and downstream OIDC subject bindings. It generates separate service-local passwords; qBittorrent's native salted PBKDF2 setting and Caddy's bcrypt gate are different verifiers of the **same** grant. Files readable only by one service retain that UID. Caddy gets separately permissioned copies where required; CA private keys never go to the proxy. Planka leaves terms acceptance to the human in the native UI. Normal rotation, account recovery and MFA enrollment are **native** actions, not re-running first boot.

For the original human password, a trusted root operator can run `/usr/libexec/p0/owner-access SERVICE /root/PRIVATE_DIR/NEW_FILE` where the destination directory is root-owned mode `0700`. Supported local credentials: `keycloak`, `donetick`, `erpnext`, `mastodon`, `planka`, `qbittorrent`, `seafile`. The helper writes `login=` and `initial-password=` to a new `0400` file, never to stdout, and does not reset a rotated credential or assert the app is ready. Deliver it over a private channel. Keycloak requires native password change and TOTP enrollment at `https://auth.p0.home.arpa/realms/p0v3/account/`. BookStack/Firefly use the commissioned OIDC identity. No host port is automatically published; private reachability and trusting the appropriate site CA at a client are separate from claiming the site.

An initializer's attempted/completed markers record native effects. Never erase them or spend a second native write after an uncertain result. Back up and restore **all** of the unmounted `P0SITE` using the authenticated cold-site tool, including policy, claims, keys, render slots, original inputs, OCI store, application volumes and initializer state. A replacement root with a different plan is not implicit migration.

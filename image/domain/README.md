# Disposable datamancy.net deployment

This is an **opt-in build and deployment**, not a switch on existing sites. The normal
[Debian build](../README.md), private shared-site suite and scoped tests do not need
Cloudflare, a public certificate or a listener. This profile starts a new Debian
site from a verified QCOW2, with no journey dispatch or actor handoff. It is not a
production install, an upgrade, or evidence of a client login. See the separate
[production cutover proposal](production-cutover.md) for the proposed DNS and
access policy, prerequisites, and rollback. SSO is the full-stack profile;
[DoneTick direct](#separate-donetick-direct-image) is a
separate single-app build and lineage, not a runtime setting.

## What is reachable

| Layer | Contract |
| --- | --- |
| Public DNS | Temporary, explicit, DNS-only IPv4 records. The apex and wildcard remain proxied, mail remains DNS-only. The three base A records must agree with the supplied origin IP. |
| Router and host | TCP 443 to the machine's LAN address, retaining the original source IP. One to eight approved external IPv4 addresses, no CIDRs. The host forwards bytes, not HTTP or decrypted TLS. No port 80, UDP, wildcard bind, Cloudflare proxy or LAN hairpin required. |
| QEMU | Restricted user network. One ephemeral loopback forward to guest 8443. No guest uplink, mail forward, RTC tap, public administration socket or public access to the original private Caddy. |
| Guest | Separate Caddy on an internal network shared only with the existing Caddy. Exact SNI and Host, no dynamic certificate issuance. The proxy connects with the corresponding upstream SNI and site-local trust root. The original app routing, access checks and internal PKI remain in force. |
| Identity | `https://auth.datamancy.net/realms/p0v3`; only `/realms/p0v3/*` and `/resources/*` pass on the auth hostname. No master realm or admin API. The compiled realm retains the two built-in account clients and 17 confidential application clients with exact HTTPS callbacks. Mail identities and verification mail stay private. |

The [allowlist](policy.py) and `bundle/domain.json` name every SAN and public DNS
lease. Under `datamancy.net` the labels are `auth`, `keycloak-auth`, `api.matrix`,
`matrix`, `matrix-auth`, `matrix-rtc`, `chat`, `element`, `home`, `jellyfin`,
`groupware`, `files`, `office`, `notebooks`, `social`, `forgejo`, `planka`,
`websearch`, `wiki`, `donetick`, `erp`, `firefly` and `firefly-importer`.
The nested `api.matrix` needs its own SAN. `qbittorrent`, `decisions`, `kopia`,
`grafana` and `prometheus` are **not** public routes, even if wildcard DNS answers.
This does not expose mail protocols, public media/ICE, peers or direct-only native
hosts. `matrix-rtc` here is HTTPS signaling only. The OAuth gateway uses a secure,
HTTP-only, zone-scoped cookie and fixed return hosts. Use this only on an
operator-controlled zone without untrusted sibling origins, with disposable client
profiles. A gateway check is not proof of application SSO.

## Build in private scratch

Run from the checkout, as a non-root operator. Use the [normal build prerequisites](../README.md#build)
plus Python 3.13, `patch`, Go 1.25.12 linux/amd64 on `PATH`, and pre-fetched
dependencies. Include `/usr/sbin` on `PATH`. Use the composed SSO inventory
(45 archives), **not** a production site's store or a different Jellyfin generation.
The builders check the private base archives, the generated auth plan/realm and
Caddy template, and each rebuilt adapter's SHA-256. For DoneTick provide the
v0.1.91 source tar (`ff69bfe0ea3bb3c980ab1372bd23a0714df2a10b6690c8275d68a5521f03f312`)
and a populated module cache for all three Go programs, including `github.com/coreos/go-oidc/v3@v3.17.0`, `golang.org/x/oauth2@v0.36.0` and `github.com/go-jose/go-jose/v4@v4.1.3`. Use the [PostgreSQL-enabled inventory](../databases.md), not a SQLite-era application archive.
For Jellyfin use the [pinned SDK and plugin ZIP](../../graph/components/jellyfin/oci/sso/README.md).
Do not change the pins to accept a mismatch.

```sh
umask 077
export PATH="/usr/sbin:$PATH"
python3 -B image/domain/adapters.py "$oci_dir" "$donetick_tar" "$dotnet_sdk_tar" \
    "$plugin_zip" "$go_module_cache" "$work/adapters"
image/domain/build.sh "$oci_dir" "$work/adapters" "$work/release" "$base_tar" "$epoch"
(cd "$work/release" && sha256sum -c image.sha256)
qualification/full_stack/test-commission.sh "$work/release/bundle"
```

`build.sh` derives the full `authMode: sso` selection, compiles and composes the
private bundle, then projects a **new copy**. It changes the web authorities,
internal TLS identities, network aliases, gateway, OIDC templates and four
compiled-in adapters (DoneTick, Jellyfin, SOGo and qBittorrent). It does not
rewrite mailbox addresses or widen a user's grants. It adds the separate
frontend, checks input bindings, builds `domain.qcow2`, runs `qemu-img check` and
writes `image.sha256`. No site key, Cloudflare credential or public leaf goes in
the image. Keep the approved image hash independently of the file being booted.

### Operator package review (not an admitted release)

The ordinary build above has only the disposable commissioning path. An explicit
`image/domain/build.sh --with-operator …` also requests the compiler's complete
[OWNER1 projection](../commissioning.md#operator-only-sso) of the new domain graph.
It is **expected to refuse publication while `OPERATOR_RELEASE_LOCK` is empty**.
Do not use a rehearsal image, change that lock to get a green build, or populate
it from the candidate's own manifest.

The staging **bundle** includes both template sets. The operator **disk** installs
only the operator render projection, the `operator-only-sso-v1` policy marker,
empty template mount targets and `qualification.sha256`. `qualification.tar` is a
separate build output for the two fresh disposable qualification sites only.
Supply `--fixture-archive /path/to/qualification.tar` alongside `--media-actors`
to `qualification/full_stack/run.py` for that root. The guest preparation override
checks the exact archive against the root before using it. Neither the ordinary
lab image nor a production boot needs this argument. Never attach a site disk to
the disposable launcher. See [inventory and limits](../../docs/production-diagnostic-boundary.md).

To inspect the compiler output without assembling a disk, run this on a fresh,
unmodified full-domain bundle from the same sources, in private scratch:

```sh
./gradlew --offline :exportOperatorProfile \
  "-PoperatorReviewBundle=$bundle" "-PoperatorReviewOutput=$work/new-export"
python3 -IB image/domain/owner_release.py "$work/new-export"
python3 -IB image/tests/test-operator-projection.py "$bundle" "$work/new-export"
```

The independent template check covers all 143 files, the original full issuer,
renderer ownership and modes, and actual recipients. The package builder compares
the shared files before copying only the three operator members into its unpublished
staging tree. The assembler checks the whole package digest (including actual OCI
archives, adapters, units and both template sets), then the exact package/image
pair before publishing. The package digest hashes `sha256sum` lines for all regular
files with `./` paths in bytewise path order. The image pin also covers the Debian
base, kernel, boot media and installed helpers. Neither check proves a login,
a successful reboot or recovery, or authorization to deploy.

In a private rehearsal on 16 December 2026, the extracted root matched the independent
722-entry package manifest `640c9d0ab1c850ef0a113fe196c0b3992ef0bfa9c7130d3dac072ec6dcc06e1d`,
including all 45 embedded OCI archives, both template sets and the executable Kopia task.
The 143 operator templates matched an independent reconstruction (24 substitutions).
This was a **scratch-only** assembler, not an admitted release or deployment approval.

On 17 December, a clean Git export of `c827847` reproduced the rendered bundle but not the compiler JAR's ZIP permissions. The 3,899 entry names, order and contents matched. After setting explicit file and directory modes on the root JAR task, two isolated offline builds with different input modes each passed 149 tests and produced the same JAR (`12e42f3b88442bec51bf60e4e5461adc50910b1908bf05c1d17fcacc58a30ea5`). Distribution launcher modes were not changed.

The new compiler reproduced the 577-entry domain manifest and all 143 independently checked operator templates. The merged package again matched the 722-entry digest above. A private assembler copy with just the previously inspected package/image pair pinned accepted the build. `owner-image2` matched `owner-image1` by SHA-256 (`6d64414e26d280aef3f1dcdefea9c3c4fbfd8227c571def263a3888f15d0ec80`) and byte comparison. This is a replay from pinned local inputs, including prebuilt adapters and OCI archives. It does not establish upstream reproducibility or change the checkout's empty release lock.

The first synthetic, NIC-free `OWNER1` boot of `6d64414e…` reached database readiness,
including an empty corpus, then **failed** three of 16 pre-login checks. It stopped
cleanly (13,579 application files of at least 100 bytes; Jellyfin was the only SQLite
store). The launch guard did not proceed to reboot. Inspection of the packaged code
identified three incorrect test assumptions:

- JupyterHub creates an allowed user at startup. Check one inactive non-admin
  `p0-notebook-owner` bound to the original subject, not an empty users table.
- Mastodon has one OIDC owner **and** the [disabled RSS service accounts](../../graph/components/mastodon-rss-publisher/r1/README.md).
  Verify all 47 catalog bots and their observer, no other users, one matching OIDC
  identity and no posts. Do not equate 49 local rows with 49 people.
- Wiki.js v3 serves `/_ready` with `{"status":"ready"}`. Select the exact route and
  response from the release binding before the request. The v2 `/healthz` probe is
  not a fallback. Both require verified TLS and denial of `/finalize`.

A second fresh boot passed the Hub check but stopped at `owner-social` before the remaining probes. It shut down cleanly (13,557 files, Jellyfin only). The packaged Mastodon `Account#bot?` is a Ruby predicate; the database has no `accounts.bot` column. The bootstrap's `bot=true` writes `actor_type='Service'`. Check that exact type on each feed and accept only unset or `Person` on the owner and observer. The PostgreSQL test now uses the packaged nullable string column and rejects `Application` even though the Ruby predicate also considers that type automated.

The corrected [pre-login checks](../../qualification/full_stack/owner_prelogin.py)
are for synthetic, not-yet-used sites. Do not run them as a health policy on an
active installation or count offline SQL controls as a successful commissioning.

The third synthetic installation (`owner-trial3`, same `6d64414e…` image) passed all 16 checks on commissioning and again on a clean same-disk reboot without supplied policy. Independent review matched the policy, subject, disk UUID, site identity, image and original public recovery binding. Both guests stopped cleanly with complete memory telemetry. The stopped inventories covered 13,560 and 13,589 regular application files of at least 100 bytes respectively; Jellyfin was the only SQLite store. This is pre-login evidence, not a demonstration of operator access, image admission or deployment.

The same stopped synthetic site also passed a separate cold recovery exercise. The 160 GiB logical disk was compressed before age encryption. The decoder had read-only access to the ciphertext, original recovery identity and pinned helper, a new writable destination and no original site path. The restored sparse disk matched the separately retained byte digest, size and filesystem UUID before boot. A new firmware copy and the same inspected root booted it without a commissioning policy. The original subject and site identity, all 16 pre-login checks and clean-stop telemetry matched; only Jellyfin SQLite was present among 13,568 files. The original stopped disk remained unchanged. This is same-host recovery of the unused synthetic site, not recovery of an active operator's work or independent host-loss protection.

On 17 December 2026 a **different fresh synthetic OWNER1 site** (`owner-trial7`, same `6d64414e…` root) passed all 16 pre-login checks and a Chromium first-use exercise. Trial 4 had stopped before commissioning on an image descriptor offset check. Trials 5 and 6 failed during enrollment; trial 6 localized the failure to reading verification mail. The private harness had forwarded port 2993 to the VM without the disposable guest's IMAPS proxy to the mail container. Trial 7 used the existing guest proxy on an isolated network, without changing the image or reusing an attempted enrollment.

The browser followed the actual private verification link, changed the initial password, enrolled TOTP and matched the verified account to the commissioned subject. After sign-out a fresh context used the new password and TOTP. JupyterHub then accepted that session via S256 PKCE without a second login, showed the assigned `p0-notebook-owner`, opened JupyterLab and acknowledged worker shutdown. The VM stopped cleanly; telemetry and the stopped inventory (13,587 files, Jellyfin SQLite only) passed. Private result SHA-256: `d1432fa582ed50aae26b3b9bb9963870913164138bd77f4b7f76123b85530555`.

This was a disposable site with private routing for genuine domain names. It did not exercise post-enrollment disk recovery, all application permissions, real owner custody, ordinary LAN/WAN access or release qualification.

A subsequent fresh `owner-trial8` tested **recovery after use** on the same private image. After the 16 pre-login checks and first-use enrollment, Chromium opened the assigned JupyterLab worker, executed one uniquely marked calculation (`43 × 79 = 3397`), saved it, stopped the worker and reopened it. A fresh contents GET and the rendered output both matched before shutdown. The controller retained only the synthetic returning password and TOTP state in a sealed anonymous memory file for the duration of the exercise, not a browser session or the initial handoff.

The stopped disk was hashed, compressed and encrypted. With original paths hidden, the isolated decoder restored a different sparse disk with the same byte digest, logical size and filesystem UUID. Fresh firmware booted that disk without a commissioning input or credential export. The observer verified the original claim, site and subject, non-admin notebook assignment and saved file before login. A new browser authenticated with the changed password and TOTP, followed the Hub SSO flow and verified the original source, execution count **1**, exact stdout and visible output without re-executing the cell. Both boots stopped cleanly with verified telemetry. Inventories (13,568 and 13,612 files) found Jellyfin and the two private notebook SQLite stores only. Cut receipt SHA-256 `a6790e02f8d7c75d8489140019e32515934536a3c48b94d1bc20fc12f5966721`; restored readback `0c9d8ea42702edc725d2c63889187c49932a664c29d67f13c33cfb084a8790d2`. This demonstrates same-host recovery of that synthetic account and notebook, not recovery of a lost authenticator, every application, or a production site.

## Infrastructure-only checks

```sh
python3 -B -m unittest discover -s image/domain
image="$work/release/domain.qcow2"
# Set pin to the independently verified 64-character SHA-256.
run=$(mktemp -d "$work/smoke.XXXXXXXX")
python3 -B image/domain/smoke.py "$image" "$run" --sha256 "$pin"
```

Use an owner-only scratch directory and a **new** run directory per invocation.
The VM requires KVM, OVMF, QEMU, the existing disposable commissioning choices
(including a version-appropriate saved qBittorrent acknowledgement), and 178 GiB
free scratch at admission. The cumulative SSO infrastructure boot uses 8 GiB
initial RAM and the same grow-only policy as the qualification runner, with no
fixed up-front RAM gate. The legacy fixed-memory direct infrastructure launcher
retains its 40 GiB host admission gate; the separate stock DoneTick qualification
uses its own scoped VM. Boot can take tens of minutes. Smoke uses two ephemeral, process-trusted test leaves. It verifies
SNI, certificate replacement, real Keycloak discovery, advertised OIDC endpoints,
S256 support, a signing key and admin/master exclusions through the guest edge,
then shuts down. No certificate is installed in a client trust store. This is
**not** public trust or Internet reachability.

## Certificates — separate operator action

Use a zone-scoped Cloudflare token with Zone Read and DNS Edit in
`~/.config/p0/cloudflare-token` (owned, regular 0600, parent 0700). Never put it in
arguments, the checkout, a guest or receipts. Install `uv`, `dig`, `openssl`,
Debian CA certificates and user systemd. Run the setup as the same non-root user
who will operate the VM. It installs the versioned Certbot environment and
stable hook copies; rerun after updating the scripts. The timer checks twice a
day with jitter and is inert until enrollment. Ensure the operator's systemd user
manager is running for unattended renewals.

```sh
image/domain/setup-renewal.sh
hooks="$HOME/.local/share/p0-domain/hooks"
python3 -B "$hooks/cloud.py" check --ipv4 "$public_ip"  # read-only
# Optional DNS write test: creates, checks and removes one temporary TXT only.
python3 -B "$hooks/cloud.py" probe
```

Issuance registers a real account and publishes the SANs in certificate
transparency logs. **Only the authorized subscriber** should accept the current
[Let's Encrypt agreement](https://letsencrypt.org/repository/) and enroll:

```sh
python3 -B "$hooks/certificates.py" issue --agree-tos
python3 -B "$hooks/certificates.py" check
systemctl --user list-timers p0-domain-renew.timer
```

DNS-01 uses exact `_acme-challenge` TXT names and waits for the authoritative
servers. It does not require a listening service or change A records. Certbot
state, account keys, leaf keys, private logs and lease intents live under
`~/.local/state/p0-domain` (0700). `certificates.py renew` checks just this
lineage, not other certificates. The host verifies the full chain against ISRG
roots, server purpose, remaining validity, exact SANs and key match. A bounded,
dedicated virtio stream delivers only the leaf chain and private key to guest
`/run`. The guest swaps versions and reloads Caddy. No DNS token crosses the link.
During a window the host rechecks once a minute and closes ingress on failure.

## Controlled publication and teardown

First, verify the enrolled certificate with a fresh guest on loopback. Without
`--publish`, no listener on the LAN or DNS lease is created. This validates the
production leaf in the guest but not public reachability:

```sh
run=$(mktemp -d "$work/loopback.XXXXXXXX")
python3 -B image/domain/serve.py "$image" "$run" --sha256 "$pin"
```

For an approved external test window, set `lan_ip` to the router's forwarding
destination, `public_ip` to the static IPv4, `client_ip` to the approved **off-LAN**
source IPv4. Determine that address from the independent client network (for
example, a test machine on a phone hotspot), not from the deployment host. On a
controlled verifier with known SSH host keys, one way is:

```sh
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ClearAllForwardings=yes \
    -o ForwardAgent=no "$verifier" 'curl --disable -4fsS --noproxy "*" https://api.ipify.org'
```

Allow only the confirmed verifier's address, never a shared proxy source. Verify
router/firewall policies first. Use absolute paths. On Debian where TCP 443 is
privileged, grant only a
transient bind capability, not root or a file capability on Python. Example:

```sh
run=$(mktemp -d "$work/ingress.XXXXXXXX")
sudo systemd-run --unit=p0-domain-window --collect --wait --pipe \
    --uid="$(id -un)" --gid="$(id -gn)" --setenv="HOME=$HOME" \
    --property=AmbientCapabilities=CAP_NET_BIND_SERVICE \
    --property=CapabilityBoundingSet=CAP_NET_BIND_SERVICE \
    --property=NoNewPrivileges=yes --property=LimitCORE=0 \
    --property=KillMode=mixed --property=TimeoutStopSec=60min \
    /usr/bin/python3 -B "$PWD/image/domain/serve.py" "$image" "$run" \
    --sha256 "$pin" --publish --bind "$lan_ip" --public-ip "$public_ip" \
    --allow "$client_ip" --minutes 30
```

The launcher reserves but does not listen on 443 and drops capabilities before
opening any credentials or executing QEMU. It checks the DNS baseline, leaf,
image pin and live issuer before publishing. It refuses occupied names rather
than overwriting them. The window is 1–180 minutes; repeat `--allow` for other
approved sources. Denials use the kernel peer, not forwarding headers. Only the
guest terminates TLS. Use `sudo systemctl stop p0-domain-window.service` to end an
open window early. During startup the launcher can wait for guest readiness
before honoring a stop, without opening the listener. Allow time for DNS cleanup
and ACPI shutdown.

From an independently routed, allowlisted network with ordinary public DNS and
system trust, copy just `verify.py` and `policy.py` and use the **guest leaf** SHA-256
printed by `serve.py` (not the QCOW2 hash). Do not use hosts-file overrides,
custom trust or NAT reflection. Wait for DNS caches to expire if needed.

```sh
python3 -B verify.py --public-ip "$public_ip" --leaf-sha256 "$leaf_sha256" --receipt edge-smoke.json
```

This checks DNS answers, certificate chain and name, the expected leaf and
issuer metadata only. An optional receipt records the checked leaf, profile and
origin IPv4, not the network location. Record the independent network
separately. A same-LAN test using real DNS, the public IP and a valid certificate
can verify the router's reflection path, but is not an off-LAN receipt. Do not
allowlist the router's LAN IP: it can hide the original TCP source. The verifier
never sends credentials, requests a code or logs in. Do not count any of these
checks as a client journey.

The listener and open connections close before the owned DNS-only records are
removed. If publication or issuance is interrupted, ensure the corresponding
worker is stopped, then use `python3 -B "$hooks/cloud.py" recover-a` or
`recover-txt` and repeat `check`. The lease journal binds removal to the original
name, value, random ownership comment and, when available, record ID. Conflicts
are left for review. DNS TTL is a cache lifetime, **not** automatic record removal.
Keep the private state until the zone has been reconciled. No operation removes
the original apex, wildcard or mail records.

## Separate DoneTick direct image

`build-direct.sh` selects the native-only DoneTick closure and projects
`donetick-native.datamancy.net`. Use the reviewed v0.1.91 circle-scoped **direct**
PostgreSQL OCI, not the similarly named SSO archive. The projector pins Caddy,
DoneTick, PostgreSQL and the relevant compiler outputs. The database and its
one-shot initializer are internal only. Guest Caddy uses its site-local CA on the
internal link. No Keycloak, gateway or mail services are installed; signup is
disabled in the serving application. The only added CORS origin is the stock
Android WebView's `https://localhost` (already present in the generated native
serving config). The enrollment-only configuration is not reachable from Caddy.

```sh
image/domain/build-direct.sh "$direct_oci_dir" "$work/direct" "$base_tar" "$epoch"
python3 -B "$hooks/certificates.py" issue --profile direct --agree-tos
python3 -B "$hooks/certificates.py" check --profile direct
python3 -B image/domain/serve.py "$work/direct/domain.qcow2" "$run" \
    --sha256 "$direct_pin" --profile direct
```

The direct profile has its own one-name certificate and renewal timer. For a
controlled public window use `--profile direct` on the launcher and on the
external verifier (with the direct leaf fingerprint). DNS `check` and recovery
take that same flag. The verifier checks the trusted leaf, resource endpoint,
exact WebView CORS allowance, refusal of a foreign origin, and disabled signup.
This is not evidence of a publisher Android login or task completion.

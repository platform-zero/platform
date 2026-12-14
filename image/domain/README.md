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
and a populated module cache including `github.com/coreos/go-oidc/v3@v3.17.0`.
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
OCI, not the similarly named SSO archive. The projector pins both input archives
and the relevant compiler outputs. Guest Caddy uses its site-local CA on the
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

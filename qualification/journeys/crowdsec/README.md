# CrowdSec: manage two private test decisions

**Operator CLI journey passed twice on fresh Debian sites.** [Selection](../../../release/p0-qual-crowdsec.json), QCOW2 SHA-256 `b562b2737337af98d9169fcb8c40fbaae7b36342e5efc38600aff8e855735e44`.

With no guest NIC, the observer used the installed `cscli` and its private LAPI configuration as the guard's service user. It first verified LAPI status and absence of decisions for two documentation-only IP addresses. It then added and read back two distinct decisions with the fixture reason and expected scope/type. The 18-second decision expired while the 30-minute one remained; deleting the latter by its recorded ID left both addresses clear. A separate unauthenticated read of the private decisions API, using the selected CA and verifying `guard` as the TLS hostname, returned 403. Neither fixture address received traffic.

| Fresh site | Expiring / removed decision IDs | Denial | Operator witness | Exit |
|---|---|---:|---|---:|
| 1 | 1 / 2 | 403 | `P0-DECISION passed 1 2 403` | 0 |
| 2 | 1 / 2 | 403 | `P0-DECISION passed 1 2 403` | 0 |

The identical IDs belong to separate new sites. This qualifies **decision management**, not attack detection, bouncer enforcement or traffic blocking. Repeat with `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/crowdsec/run.py "$image" "$private_scratch"`. The runner deletes the site disk and firmware copy after shutdown.

## Generated auth modes (schema 2)

For the shared resolver tested on multi-product builds, see [CrowdSec through the shared stack generator](GENERATED-STACKS.md). The single-root receipts below remain scoped to their original images. Both of those selections request only `v3/crowdsec/r1`. [Direct](../../../release/p0-qual-crowdsec-direct.json) emits just the guard initializer, guard daemon and private `guard-data` network. There is no issuer, auth gateway, Caddy, or socket UI in that closure. [SSO](../../../release/p0-qual-crowdsec-sso.json) adds the issuer and gateway. Only an authenticated realm `operators` member may use `decisions.p0.home.arpa`. Caddy verifies the gateway response, replaces subject/group headers and sends the authorized request over a private Unix socket. It is not on the LAPI network. The worker calls shipped `cscli` with fixed argument forms: inspect one address, add an 18-second or 30-minute IP ban, or remove a ban by ID after reading back its address and operator-subject tag. Neither shell commands nor LAPI requests are accepted from the browser. The console has no independent app cookie or password.

### Generated direct receipts

Direct QCOW2 SHA-256: `165983764d6e70d8c5f898ffcdc1843c796c0b7fc7cf3b0e66667a235e3082b5`. Each invocation of `run.py` cold-booted without a NIC, used the guard's native credentials, and performed the same lifecycle and verified-TLS unauthenticated check described above.

| Fresh direct site | Expired / removed ID | Unauthenticated LAPI | Exit |
|---|---|---|---:|
| D1 | 1 / 2 | 403 | 0 |
| D2 | 1 / 2 | 403 | 0 |

### Generated SSO driver

Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/crowdsec/sso.py "$image" "$private_scratch"` once per fresh site with the [browser prerequisites](../seafile/README.md). The opt-in disposable roster reuses the existing ungrouped metrics visitor and its verification mailbox; it does not grant any additional role or install Prometheus. The driver checks a cold operator login, warm account-console-to-gateway return for the same subject, decision creation/readback, nonoperator refusal, expiry, explicit deletion, separate issuer/gateway logout and re-challenge. Do not count a VM-ready line as an SSO pass.

### Generated SSO receipts

SSO QCOW2 SHA-256: `8c5594b827833671165013f1de21736a6f6433be845a776e72dbaacba055f80e`. Each site returned from the Keycloak account console's warm issuer session via client `p0v3-edge` and gateway path `/oauth2/callback` to the correct operator subject, without another password. The ungrouped account received the gate's 403 on the exact address and on removal of the live ban. The operator confirmed that ban remained, removed it by ID, and saw no active ban on a fresh read. After separate issuer and gateway sign-out the protected address prompted for login again.

| Fresh SSO site | Ready | Operator subject | Expired / removed ID | Denied read / remove | Exit |
|---|---:|---|---|---|---:|
| S3 | 256.1 s | `4759a8c5-2caf-46b5-90b4-30a608991ec1` | 2 / 1 | 403 / 403 | 0 |
| S4 | 320.1 s | `07fe251c-d151-405d-9169-29e7a243df8f` | 2 / 1 | 403 / 403 | 0 |

The first two SSO attempts timed out at ban creation and do not count. Chromium sent `Origin: null` on a native form POST under `no-referrer`; `same-origin` preserves the strict origin check without sending a referrer off-site. This qualifies operator decision management only, not attack detection, traffic enforcement, recovery, or a full release.

# CrowdSec through the shared stack generator

Both builds used the schema-2 [resolver](../../../compiler/src/main/kotlin/net/datamancy/platform/GuestAuthGraph.kt) and [capability catalog](../../../graph/resources/fragments/guest-auth-catalog.json). The companion roots differ deliberately: these cases exercise a native web service and a manual task in direct mode, and an inherited user journey in SSO mode. Only the CrowdSec operator journey is scored here.

| Mode and selection | What the generator composed | QCOW2 SHA-256 |
|---|---|---|
| [Direct](stack-direct.json) | CrowdSec, Jellyfin, Kopia; Caddy for Jellyfin. No issuer, gateway or decision console. | `35d9978fb90df5787f36b3218f01b8b5f2f4d644ef4cc0714aa4ab4e372ad4b0` |
| [SSO](stack-sso.json) | CrowdSec and node-exporter; the latter inherits the Prometheus gate. Both journeys share one issuer/gateway closure. | `6f8df02e4556191c50676f88c3b80e03c7b6298caf3e62c9131b438b166649c8` |

## Direct receipts

Each [CLI run](run.py) cold-booted a new no-NIC Debian site, used shipped `cscli` to create and read two test bans, observed one expire, deleted the other by ID, and confirmed both absent. An unauthenticated read to the private LAPI over verified TLS returned 403.

| Site | Expired / removed ID | Witness | Exit |
|---|---|---|---:|
| D1 | 1 / 2 | `P0-DECISION passed 1 2 403` | 0 |
| D2 | 1 / 2 | `P0-DECISION passed 1 2 403` | 0 |

## SSO receipts

On each fresh site, the [browser driver](sso.cjs) performed a cold operator login and a warm issuer return through `p0v3-edge` with a cold gateway, without a second password. The console subject matched the account console. An independently authenticated nonoperator got 403 on the exact IP and 403 trying to remove its live ban. The operator verified the short ban expired, the long ban remained, then removed the long ban and checked absence. Ending both issuer and gateway sessions caused a fresh challenge.

| Site | Ready | Operator subject | Expired / removed ID | Denied read / remove | Exit |
|---|---:|---|---|---|---:|
| S1 | 297.1 s | `b02d2bf6-af42-45cc-ba65-c94e7049b52e` | 2 / 1 | 403 / 403 | 0 |
| S2 | 224.1 s | `d5fd7e14-3bd5-41c8-991e-d5bef048efcd` | 2 / 1 | 403 / 403 | 0 |

## Reproduce

Build each selection with `image/build-profile.sh image` as described in the [VM guide](../../../image/README.md#stack-authentication-schema-2), with local pinned OCI archives and the Python-capable Debian base. Inspect `bundle/auth-plan.json`, `bundle/units/`, and the rendered ingress template. Run `image/tests/check-input-bindings.py` on each bundle. With the [browser prerequisites](../seafile/README.md) installed, run each command twice (each invocation allocates a fresh site):

```sh
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/crowdsec/run.py "$direct_image" "$private_scratch"
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/crowdsec/sso.py "$sso_image" "$private_scratch"
```

The input-binding checks passed for both composed bundles. A rebuild of the schema-1 CrowdSec selection matched its prior bundle's non-OCI files. Neither those offline checks nor the CrowdSec receipts qualify the companion products' user actions, enforcement, recovery or a full release.

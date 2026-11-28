# Partial Prometheus native witness (disposable guest only)

This is a guest-specific projection of `historical-samples` from `qualification/runners/prometheus-native.py` and the `prometheus / workflow / HEADLESS / NATIVE` row in `qualification/cases/manifest.json`. It uses the same technique as that assertion: compare the value and the **raw scrape timestamp**, queried separately at one explicit evaluation time. It does not emit a qualification adapter result. A `partial` record is not a manifest case pass.

## Selection and inputs checked

Sources: `release/p0-canonical-full.json`, `release/downloaded-candidate-inventory.json`, the selected fragment recipes/configs, and the public canonical r10 ingress policy plus `GuestIngressInputs.kt` and `GuestIdentitySiteInputs.kt`. The guest compiler takes config IDs from the exact acquired OCI archives, not mutable tags. This hook pins the published Prometheus candidate config ID and is intentionally specific to this selection.

| Candidate | Selected recipe and usable guest inputs | Private origin |
|---|---|---|
| Prometheus v3.15.1 (`d445d180…` manifest) | `v3/prometheus/r2`: literal `prometheus.yml`, 15-second self-scrape of `prometheus:9090`, TSDB at `/prometheus`, 7-day retention. No rule file, test textfile fixture, or native bearer grant. | `prometheus.p0.home.arpa` (Caddy group route); **not** `metrics.p0.home.arpa`. Positive native read uses only the selected guest container's `prometheus-web` IP. |
| Loki 3.7.9 (`569e5cab…`) | `v3/loki/r1`: literal `loki.yml`, filesystem TSDB, `auth_enabled: false` on `metrics-private`. Alloy r1 forwards to it; there is no site-owned A11 Alloy test log/oracle. | No Caddy route; `loki:3100` is private. |
| Grafana 13.3.0 (`6e5d3063…`) | `v3/grafana/r2`: literal read-only `p0-prometheus` and `p0-loki` proxy provisioning; guest-first-boot runtime operator env. No A11 Viewer grant, original dashboard, or persisted A11 source oracle. | `grafana.p0.home.arpa` (Caddy group route); native service `grafana:3000`. |

The hook does GETs only. It reads `process_start_time_seconds{instance="prometheus:9090",job="prometheus"}` from the original configured self-scrape (not directly from `/metrics`), checks the exact single labeled vector and its evaluation timestamp, and compares that value with `scalar(timestamp(...))` at the same instant. Fresh only may poll for an acknowledged empty vector; recovery uses only the original instant and requires an exact commitment match. It also requires an empty result before the series existed (`time=1`). It separately checks Caddy over TLS with the guest's existing local CA: anonymous same-route must get 401/403 or a 302 to the private Keycloak authorization endpoint for `p0v3-edge`; wrong HTTP Host over the same verified SNI must get 404/421. Redirects are not followed. Socket failure, 5xx, access, wrong redirect or an exposed native result are not denial evidence. No test metric, rule, credential, dashboard, log or enrollment is created. No app response, auth state, sample value, raw scrape timestamp or site files leave the guest.

## Opt-in OVMF integration

For a future disposable witness only (not an offline test):

```sh
python3 -EB image/test-commission-ovmf.py FULL_IMAGE NEW_PRIVATE_RUN_DIR \
  --planka-notice PUBLIC_DISPOSABLE_NOTICE --accept-disposable-qbt-notice \
  --reboot --cold-restore --prometheus-history
```

- The CLI requires a new commissioned full run (135 selected units) with both recovery flags; it rejects report-only and standalone. The usual first `unclaimed` boot gets neither history credential nor extra time. The existing no-NIC OVMF transport is unchanged.
- `commission-observer.sh` stays the native observer. Once its mount, units, inputs, policy, site identity, Kopia and native checks pass, the opt-in additionally requires all native rows verified, RSS native-disabled, and the expected fresh/prior initializer classes before calling the helper. Only `commissioned` (`fresh`), `reboot` and `restored` get `p0-observability` via the existing public SMBIOS test credential transport. The recovery boots also import `p0-observability-held`, the exact host-held fresh commitment plus LF; they do not get a commissioning policy or a source disk alongside the restored disk. Neither history credential grants any application access.
- The helper runs with `env -i` and `timeout -k 2 105`; the guest observer and host boot budgets each get an additional 110 seconds on those three boots only. Local inspect/HTTP calls are also individually bounded. A failure, timeout, or bad output does not produce a ready marker for the opt-in. Helper stderr and noncanonical stdout are not forwarded. No raw serial, headers, cookies, sample values or raw scrape timestamps are written to the evidence. Existing owner-private run directory and filtered/credential-redacted artifacts are retained.
- Host acceptance runs the existing mount and readiness validation, `classified` duplicate checks and `initializer_continuity` first. Then it requires one exact `P0-OBSERVABILITY prometheus-historical-samples partial …` record before one successful final marker. Malformed prefixed output is projected to a fixed invalid marker. Both recovery invocations receive the same originally accepted fresh commitment held only as run-local custody on the host; all three boot IDs must differ. The commitment is a comparison digest, not an attestation or signature.
- Existing cold checks are not replaced: clean shutdown and unmount; source fsck; refusal of the wrong age identity and overwrite; separate single-link, byte-identical cold P0SITE prior to restore boot; restored fsck and untouched stopped source and root checks after. Only then does the host print `PARTIAL: Prometheus …`. Boots must occur within retention. A distinct boot ID does not prove restore isolation or initializer continuity by itself.

Provenance: the existing observer and driver are edited in place from product commit `b15b1122bd66018d8877e810bb6bda99b32d5e62`. The existing observer's latest source change at that base is `037e1dfcafbb68bdb5388772c9ed15d68d173c71` (portal native probe); its checks and output rows are retained. The four new files derive from the reviewed `qualify-observability.patch` (SHA-256 `d070b0c7288c608d959bfbee15ccc71e2d7efd230e0194014b978de700be9da0`). No release assets or `ovmf_test.py` are changed.

## Wire compatibility and limits

The synthetic redacted transcripts exercise the expected guest wire format, not captured application data. The pinned config selects the exact self-scrape labels; its single float instant vector has a numeric evaluation epoch and a quoted sample value, with labels in sorted order. `scalar(timestamp(...))` returns the raw sample timestamp as a quoted value in a scalar pair, not the numeric evaluation epoch. The explicit whole-second evaluation time and compact response without warnings match the closed grammars; alternative labels, extra rows or fields and stale/future/non-finite values fail closed. HTTP/1.0, `Connection: close`, and no `Accept-Encoding` avoid chunking/compression; both verified `Content-Length` and bounded close framing are tested. Malformed, encoded, oversized or ambiguous replies are not treated as success.

The public canonical r10 ingress template places the Prometheus host on the internal CA (not a mounted external leaf). `GuestIngressInputs.kt` rebases it to the guest zone and adds an unmatched-host 404. The tested 302 models the private auth-gateway redirect with a redacted cookie/state, including Go's HTML link body. In particular, an encoded return URI can still contain the metric name in that body, so the parser allows only an empty body or the exact escaped link to the already validated private issuer URL. It requires exactly one `client_id=p0v3-edge`. Neither the redirect nor its cookie is used. Unknown redirect/body variants fail closed, not as successful denials.

## Remaining manifest assertions

- **Prometheus:** the fixture-specific `historical-samples` and original A11 `source-oracle-readback` still require the synthetic Node Exporter series and generation-bound oracle; `rule-evaluation` still requires the real firing `P0SyntheticMetricObserved` rule. This check's edge negative is not the A13 QClient bearer `authorization-denial` comparison (admitted positive and denied principal on the original endpoint). `restore-isolation` and `bootstrap-not-replayed` are external recovery assertions, not claimed by this hook.
- **Loki (not exercised):** `owned-log-query`, `historical-log-readback`, and `authorization-denial` still need the original same-generation Alloy result and indexed log with matching timestamp/content/hash and the denied client's actual network-drop proof. Its restore also needs its own `source-oracle-readback`, `restore-isolation` and `bootstrap-not-replayed`.
- **Grafana (not exercised):** `dashboard-query`, `role-denial`, and `authorization-denial` still need the enrolled Viewer, original numeric user/dashboard IDs and content, fixture datasource query, and actual role/app denial. Its restore also needs its own `source-oracle-readback`, `restore-isolation` and `bootstrap-not-replayed`. The generated runtime operator env is not a Viewer handoff.

## Offline verification

```sh
bash -n image/tests/commission-observer.sh
bash -n image/tests/qualify-observability.sh
shellcheck image/tests/commission-observer.sh image/tests/qualify-observability.sh
python3 -IB image/tests/test-qualify-observability.py -v
python3 -EB image/test-commission-ovmf.py --self-test
```

These tests use synthetic protocol transcripts, public fixtures and command doubles for the comparator, phase gates, routing, cold-check ordering, and refusal paths. No disk, credential, site, case state, VM, or live service was accessed. They show that these source-shaped responses parse, not that a particular live guest emits them. There is no runtime or manifest qualification result.

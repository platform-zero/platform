# Generated node-exporter qualification

[SSO selection](stack-sso.json) requests `v3/node-exporter/r2`. The compiled plan records `via:prometheus`: the authenticated human entrance is the Prometheus Query/Targets UI, gated by Keycloak. The exporter remains on the private scrape network. There is no exporter user account, new listener, fixed workload inventory, or direct auth pair.

Debian QCOW2 SHA-256: `96e813267582cbfbdf9a10797bf9fcbdb3f92841673ceaa4acf27e167a0472db`. On two fresh sites with verified private HTTPS, the metrics reader used the shipped Targets view to select `node-exporter`, confirming the single healthy `node-exporter:9100` target. In Query → Table, the reader executed `node_exporter_build_info{job="node-exporter",instance="node-exporter:9100"}[1m]`. The display matched the raw matrix for node-exporter `1.12.1`, revision `6044da783597cc3b57aef7580ddcdcff58a4ee99`. The same series then supplied an original scrape timestamp strictly after the first evaluation, not just another evaluation of the same samples. An independently verified ungrouped user got 403 on Query and on the exact query API URL. These denials are at Prometheus ingress, not the exporter.

| Receipt | Ready | First scrape | First evaluation | New scrape | Query / API denial | Exit |
|---|---:|---:|---:|---:|---|---:|
| `site1` | 73 s | 1797002463.954 | 1797002469.687 | 1797002478.954 | 403 / 403 | 0 |
| `site2` | 69 s | 1797002547.035 | 1797002561.467 | 1797002562.035 | 403 / 403 | 0 |

Direct was independently rejected with an empty OCI directory before bundle output: `canonical guest: v3/node-exporter/r2 has no direct user entry (parent)`. The binding audit passed. Both sites and all ephemeral browser state were torn down. Receipts: `/mnt/media/p0-qualification-scratch/node-auth.vpweFEqW/`.

Rerun once per fresh site with `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/node-exporter/run.py IMAGE SCRATCH --generated`. This is exporter identity and scrape freshness, not qualification of every collector, host visibility, Android, recovery or the whole release. The historical two-site evidence and the VM/container load journey remain separate.

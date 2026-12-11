# node-exporter: which build is running, and is it still reporting?

**Historically passed on two fresh Debian VMs.** For the separate two-site generated result and compiler refusal of direct mode, see [generated stacks](GENERATED-STACKS.md). This is an operator journey through the shipped Prometheus UI, not a direct probe of port 9100. It reuses the [Prometheus selection](../../../release/p0-qual-prometheus.json) and its independent operator and ungrouped visitor accounts. No metric is injected and no exporter port is published.

The operator selects the `node-exporter` pool on **Targets** and sees `http://node-exporter:9100/metrics` marked up. In **Query → Table**, they execute:

```promql
node_exporter_build_info{job="node-exporter",instance="node-exporter:9100"}[1m]
```

The visible row must show the [selected build](https://github.com/prometheus/node_exporter/releases/tag/v1.12.1): version `1.12.1`, revision `6044da783597cc3b57aef7580ddcdcff58a4ee99`. The driver compares every displayed `1 @ timestamp` with the UI request's raw samples. It executes the query again until the **same series** has a scrape newer than the first query's evaluation time. Two old samples in the first table, a later evaluation timestamp alone, or a green target alone cannot pass. A separately authenticated visitor must receive 403 on the query page and on the exact successful query URL. That denial measures Prometheus ingress, not an exporter ACL.

| Fresh site | VM ready | Latest scrape at first read | First evaluation | New scrape | Visitor UI / query | Exit |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| 1 | 228.0 s | 1796506645.284 | 1796506654.387 | 1796506660.284 | 403 / 403 | 0 |
| 2 | 194.0 s | 1796506718.710 | 1796506733.568 | 1796506733.710 | 403 / 403 | 0 |

QCOW2 SHA-256: `e5735aff296b334df3c135d5a71beffa02a3051c14764e018d55e131f96d2182`. Chromium `153.0.8010.52`, Playwright Core `1.63.0`. With the [shared VM/browser prerequisites](../seafile/README.md) and a private scratch directory, run once per fresh site:

```sh
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/node-exporter/run.py "$image" "$scratch"
```

The [historical exporter revision](../../../graph/resources/fragments/v3/node-exporter/r1/fragment.yaml) disables default collectors. This result proves build identity and fresh scraping, not host CPU, disk or textfile metrics, Android coverage, cold recovery or release approval. For the new metrics-only selection and its separate acceptance check, see [VM and container load](../grafana/VM-LOAD.md).

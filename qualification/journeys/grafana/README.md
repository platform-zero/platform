# Grafana: share a saved dashboard without granting edits

For the generated direct and native OIDC browser runs, see [generated stacks](GENERATED-STACKS.md). The unflagged runner below is the historical gateway-plus-password case.

For the provisioned infrastructure dashboard and dynamic container discovery, see [VM and container load](VM-LOAD.md). The saved-dashboard handoff below has separate evidence.

Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/grafana/run.py IMAGE SCRATCH` with [the scoped selection](../../../release/p0-qual-grafana.json). On a fresh site only, the `GRAFANA1` policy and shipped `grafana-people` helper commission an Editor and Viewer and verify their roles. Setup uses the original policy and once-only enrollment; no admin credential leaves the guest. Each actor signs in separately at the private gateway and Grafana.

The Editor uses Grafana's **Import dashboard** UI to upload a run-unique JSON file containing a table with a real self-scrape query. The Viewer finds the saved dashboard by title in Dashboards and reads `prometheus:9090` in the rendered panel. We match that UI query to the provisioned `p0-prometheus` datasource, labels and numeric sample. Using that same Viewer's browser session, a supplemental check reads the original versioned dashboard resource and tries to overwrite its title: HTTP 403. The Editor reloads and reads the unchanged title. No query or dashboard creation is substituted by a test API.

Two fresh sites exited **0 / 0**; VM ready **202 / 194 s**. Dashboard UIDs `scrapes-228b9e46a0d9`, `scrapes-5baab2f78cd9`. QCOW2 SHA-256 `3b5759537244e11e8bfe1f921abcd2572b328aba8ea54585d0839365469839c0`. Grafana 13.3.0, Chromium 153.0.8010.52. Earlier driver attempts misread backend frame labels or did not address the versioned dashboard resource; they are not passes. Scope is the Prometheus-backed dashboard and its authorization, not Loki, Android, disaster recovery or release approval.

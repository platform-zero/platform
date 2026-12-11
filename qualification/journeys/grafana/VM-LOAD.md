# VM and container load

Open **Grafana → Dashboards → VM and container load** (`p0-vm-load`). The default `p0-prometheus` datasource points to the private Prometheus service. Retention is seven days; Prometheus scrapes itself and node-exporter every 15 seconds. No workload needs its own metrics port or scrape entry.

| Scope | What is measured |
|---|---|
| Debian VM | Kernel CPU modes per vCPU, run queue/load, memory and swap, VM statistics, CPU/memory/I/O pressure, block device I/O. Guest-side sampling adds filesystem space for `/` and mounted local devices (`/var/lib/p0` is the data disk), plus network bytes by guest interface. This is not the hypervisor or a sum of container limits. |
| Running containers | The guest timer calls local `podman stats --no-stream` without container arguments. Every running container in the appliance's Podman store contributes CPU seconds, memory used/limit, PIDs, block bytes read/written and available per-interface RX/TX bytes. No graph filter, service names, ID list, app instrumentation, or per-app networking. |

Container CPU is in cores (`rate(p0_container_cpu_seconds_total[2m])`); CPU `1` means one vCPU fully occupied. `node_load5` divided by vCPU count includes runnable **and I/O-waiting** work. Use it alongside busy CPU and I/O pressure. A workload with no network interface need not have network series. Sampling is periodic, not a container event log: a job that starts and exits between snapshots may be missed. Exited containers drop out of current samples; earlier samples remain queryable during retention.

The sampler uses the guest's own mount and network namespaces. It atomically replaces `/run/p0-metrics/guest.prom` after a complete read. The exporter can only read this directory; it has no Podman socket, host-root mount, host network, capabilities or privileged mode. If container metrics are missing, check `systemctl status p0-vm-metrics.timer`, `journalctl -u p0-vm-metrics.service` and `time() - p0_vm_snapshot_timestamp_seconds`. `up=1` alone does not establish freshness. There is no log aggregator or alert receiver in this selection.

## Acceptance check

Build [the scoped Grafana selection](../../../release/p0-qual-grafana.json). Run once per blank site:

```sh
PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/grafana/vm-load.py "$image" "$scratch"
```

The fixture waits for a baseline snapshot, starts a UUID-named, network-isolated container from a local image not as a graph service, and records the guest vCPU count, MemTotal and `podman ps` names. A personal Viewer opens the **provisioned dashboard**, scrolls to the container memory chart and refreshes. The visible panel's actual `p0-prometheus` range query must return a positive numeric point labeled with the new name. The check reads this panel frame rather than relying on a virtualized legend. Through the same authenticated datasource it compares CPU count, RAM and the entire running set, requires disk/network/pressure samples, and waits for the temporary container to disappear from current results without configuration changes.

**Passed on two fresh Debian sites** with QCOW2 SHA-256 `b185883de68acc1e2d5507747e9ea3774505659bf0f97786e3bfd1760d1b1485`. Both reported 6 vCPUs, 16,376,520 KiB guest MemTotal and an exact match for 11 running containers, then 10 after exit. Both included a positive point in the dashboard panel for the temporary container and a fresh snapshot after removal.

| Fresh site | VM ready | Temporary container | Exit |
|---|---:|---|---:|
| 1 | 251 s | `load-check-bad34f3a-4e53-49e9-b11f-7a0f792b8fa8` | 0 |
| 2 | 250 s | `load-check-a8cae821-0f78-4507-9113-5c19cd23a42b` | 0 |

Earlier driver attempts waited on legend text or evaluated a chart response that predated the first scrape of the container. Those are not passes. This verifies the scoped dashboard and collection path, not a full-image deployment, application-specific metrics, alert delivery or recovery.

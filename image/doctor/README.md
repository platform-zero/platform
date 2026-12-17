# Doctor on a Services VM

Private rehearsal, not release admission. The operator-capable build installs the
inventory, console, one-shot service, **disabled** timer and Stack Health dashboard.
The timer has no install target or dependency from application startup. Do not
run the [fault fixture](../../qualification/doctor/guest.sh) on an installation.

`inventory.py` reads the compiled domain bundle, not the list of running
containers. The app / contract join is separate:

```sh
python3 -IB qualification/doctor/coverage_map.py "$reviewed_domain_bundle"
```

The inventory digest names the expected process graph, **not** the site or the
qcow2. Review the package and image independently. The guest service reads local
systemd state, Podman identity and cgroups, checks initializer receipt pairs and
volume directories and only probes allowlisted private readiness paths. It never
executes a startup command in a container. `running-only` is a coverage gap.
A 200 from one private interface is not proof of authentication, a working
consumer path or a working database. `completed` is historical initialization,
not service readiness. A change in local cgroup OOM kills is not attribution of a
particular process exit. Never subtract counters across changed instances.

## Local operator console

On an approved **disposable** installation, start `p0-doctor.timer` temporarily
with systemd, then use the local root console. No Grafana, SSO or model needed.

```sh
doc() { python3 -IB /usr/libexec/p0/doctor/console.py "$@"; }
doc health
doc collect --since 1h
doc explain --unit p0v3-vm-grafana
doc compare --before "$old_id" --after "$new_id"
doc verify --unit p0v3-vm-grafana --before "$incident_id"
doc view --unit p0v3-vm-grafana
```

`collect` returns the latest record and the available window, not every earlier
sample. `verify` compares an earlier failure to the latest stored sample only;
it cannot issue a command or close an incident. The `view` JSON is a deliberately
small **unverified** handoff for `p0 doctor explain` on Workplace stdin.
`p0 doctor brief` emits a further reduced, local prompt with fixed vocabulary.
Neither command invokes Pi or authorizes disclosure. No raw incident directory,
credentials or Podman access belong in a Worklane.

Stop the timer, wait for any active service job to finish and confirm the timer is
inactive. The last textfile can still be scraped. Its sample time, not scrape time,
must age out after 120 seconds. Stopping collection does not delete history.

Records live in `/var/lib/p0/doctor-history` (0700), outside the immutable root.
One day of samples, seven days of transition records, 64 KiB per record, 256 MiB
allocated data budget and a 2 GiB filesystem reserve. Expiry runs on append.
A busy store, low space, corruption or bad clock can prevent publication. Treat a
missing or stale sample as a gap, not healthy or a reason to replay an initializer.
Only the textfile under `/run/p0-metrics/` is intended for node-exporter.
The guest history is not an authenticated cross-site evidence interface.

## Rehearsal boundary

Private diagnostic image `580a8c3c…` packaged schema 1, not later changes to
cgroup samples or console verification. Two clean disposable runs exercised the
packaged timer, Grafana login failure and return, provisioning, Prometheus data
and dashboard rendering. The second also stopped and restarted the timer while
an outside-VM reader observed guest responses and a stalled sample clock. This
is same-host evidence only. See [the delivery gates](../../docs/p0-doctor/full-stack-plan.md).

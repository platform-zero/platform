# Doctor qualification

The [Services implementation](../../image/doctor/README.md) is separate from the original replay below. From a reviewed frozen source with the pinned Playwright dependency installed, run the isolated private diagnostic as an unprivileged user with KVM, a new private destination on the approved scratch filesystem, no other VM, and the independently reviewed managed-leaf image and signed CRL:

```sh
qualification/doctor/run-trial.sh "$image" "$bundle" "$crl" "$new_output" "$new_custody" --sha256 "$reviewed_pin"
python3 -IB -m unittest discover -s qualification/doctor
```

Never supply existing site storage. Keep custody private. The test deliberately breaks Grafana's own database route inside the disposable guest, exercises a separate throttled process, authenticates a fresh synthetic operator, checks the dashboard and temporarily stops monitoring. A clean `verified.json` is diagnostic only. Retain failures separately. The `cryptography` environment is required for the observer and correlation tests; skipped tests do not count as passes.

`attest.py` supports independently provisioned Ed25519 observer bindings and a bounded local high-water inbox. Different sources must use different keys. Authenticating an offline copy does not make it current: sequence admission is a distinct operation, and rollback of the entire verifier store needs external protection or a fresh approved epoch. `correlate.py` joins checked samples with independently scoped client evidence. No witness is inferred from an old diagnostic receipt, case plan, or application readiness.

`scan-oci.sh` is an unprivileged offline worker for finished reviewed archives or roots. It requires a fresh mount and network namespace (only loopback), a private bounded tmpfs for output and independently verified scanner, archive and DB pins. Positional arguments: scanner, cache directory, DB SHA-256, DB metadata SHA-256, archive, archive SHA-256, unused output path, optional `oci` (default), `services` or `workplace`. Root scans exclude embedded OCI archives, which must be scanned separately. Keep reports private; publish only the bounded summary. `reassess.py DIRECTORY MANIFEST --sha256 PIN` checks a separate target-to-Assessment manifest and fails on incomplete coverage. Trivy v0.77.0 Linux x86-64 tar SHA-256 `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6`; verify both archive and checksums against their Sigstore bundles, GitHub Actions issuer `https://token.actions.githubusercontent.com`, identity `https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.77.0`. Report agreement alone is not release or update approval.

## Grafana Doctor: original disposable proof, offline replay

This is a small implementation of the [Doctor design](../../docs/p0-doctor/README.md), not a new guest service. The guest collector was run in a disposable Debian Services VM. The commands below replay those observations offline without starting a VM, contacting an issuer, or using a model.

```sh
python3 -IB qualification/doctor/replay.py
python3 -IB -m unittest discover -s qualification/doctor

umask 077
d=$(mktemp -d)/snapshots
python3 -IB qualification/doctor/replay.py --output "$d"
python3 -IB qualification/doctor/doctor.py compare "$d/baseline.json" "$d/immediate.json"
python3 -IB qualification/doctor/doctor.py explain "$d/signin.json" --at 2026-12-17T00:13:31+00:00
```

Omit `--at` for current UTC: a recording more than 120 seconds old is **stale**, not a current health check. `compare` requires an identical release, expected graph, check version and boot, increasing monotonic time and nondecreasing UTC. Changing an existing record invalidates its ID. IDs detect accidental changes; they are not signatures.

## What was observed

17 December 2026, private `owner-trial14`, fresh `OWNER1` site, image `4e0fe26ef5462a1e3b7be9e094e58372295f296af1ddc7c483683eb438bb54cc`. [Trial data](grafana-trial.json) contains all seven sanitized samples, the expected graph subset, separate browser outcomes, the CPU counter delta and hashes of the private harness and stopped result. No synthetic substitutions for missing fields. Times are guest UTC. Grafana's systemd unit was active and its listener present throughout.

| UTC | PostgreSQL TCP from Grafana | Native HTTP | Interpretation |
|---|---|---|---|
| 00:13:10 | connected | 200 | Native baseline; no browser claim |
| 00:13:10 | failed | 200 | Database path already failed despite green endpoint |
| 00:13:18 | failed | 5xx | Both checks failed |
| 00:13:22 | connected | 5xx | Path restored; application not yet healthy |
| 00:13:24 | connected | 200 | Native recovery observed |
| 00:13:31 | connected | 200 | Chromium failed to reach issuer; no Grafana session |
| 00:13:34 | connected | 200 | Independent working browser verified original subject and Editor role |

The first two samples are ordered by monotonic time. The observations do not establish why the HTTP result lagged TCP. The bounded log tail no longer contained a driver marker, so the collector reported `unknown`, not a guessed driver. The separate commissioning probe verified database bindings.

### Controlled interventions and recovery

Only the private test fixture made changes. The read-only collector and offline analyst have no fault or repair commands. The fixture is not an installed or shipped launcher. Replay is not a new fault injection.

1. On an unused synthetic site, verify the pinned root, all 16 pre-login checks, private TLS and original subject. Sample the healthy service. Temporarily reject only traffic from Grafana's **container network namespace** to its PostgreSQL peer on port 5432. Sample immediately and after eight seconds. Remove the fixture rule, then sample again. Do not stop the shared database, restart Grafana or replay initialization. The failure was a path problem, not evidence that PostgreSQL crashed.
2. Separately run a two-second busy loop in a transient guest cgroup with a 10% CPU quota and a 12-second deadline. `cpu.stat` showed 20 additional throttled periods. This validates a resource signal for **that cgroup**, not Grafana starvation or guest exhaustion.
3. After synthetic enrollment, password/TOTP return and private verification mail, a separate Chromium instance could resolve Grafana but not the issuer. Observe one S256 authorization navigation for `grafana-web`, the exact redirect URI, `ERR_NAME_NOT_RESOLVED` and no Grafana session. Close that instance. Collect native health before proceeding. No credential submission was retried. In the working browser, verify the issuer session, S256 callback, `/api/user` login equal to the issuer subject, no Grafana administrator bit, `/api/user/orgs` exactly `Editor`, and one session cookie. Require explicit completion after logout, clean shutdown, stopped inventory and verified memory telemetry. These are private diagnostics, not public qualification.
4. Trials 12 and 13 were incomplete (pressure fixture and browser fault timeout, respectively). No observations were pooled. Slow migration is a **synthetic** replay of the design example. Missing data, stale time, invalid records and instruction-like markers are offline controls. No actual stuck migration, AI accuracy, automated repair, continuous monitoring or production availability is claimed.

### Collection boundary

[`grafana.py`](grafana.py) runs alongside the existing [`grafana_probe.py`](../full_stack/grafana_probe.py) inside the trusted guest observer. It samples the native endpoint, bounded phase vocabulary, system unit, image ID and a TCP connection without credentials from the container namespace. Do not grant an analyst Podman or namespace access. Transfer only the bounded JSON result. The `collect` subcommand packages that observation **offline** against a separately checked compiled bundle:

```sh
python3 -IB qualification/doctor/doctor.py collect grafana \
  --bundle "$reviewed_bundle" --release "$reviewed_image_sha256" --sample "$sample"
```

The issuer journey is a separate witness, not inferred from HTTP. `--witness` accepts a reviewed outcome supplied by the operator; the CLI cannot authenticate its provenance. The replay pins the reviewed dataset. Do not accept an arbitrary bundle, caller-supplied witness or a self-hashed record as release evidence. The PoC does not verify package admission, retain a rolling history or sign exports.

[`doctor.py`](doctor.py) handles validation, identity, comparison and freshness. [`grafana_rules.py`](grafana_rules.py) owns the application vocabulary, findings and next checks. A failed path calls for checking the listener and connectivity separately, not a database restart. A failed issuer navigation calls for a client-side reachability check, not a password reset. `repair` stays null: the harness knew what it changed; the observations alone do not authorize a mutation.

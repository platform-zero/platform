# Progressive appliance selections

`release/appliance-coverage.json` tracks reviewed graph identities, their backing closure, and evidence by stage. Selection is not boot coverage, a health response is not a functional test, and none of these private projections count toward the historical release qualification cycles. Worklane and the archived Keykeeper application are excluded; the Keykeeper compatibility identity points at `private-openbao`. See [the direct wave-7 seed and standalone OpenBao proof](appliance-seed.md) for the newer path.

| Wave | Added to Caddy and Valkey | Functional witness |
|---|---|---|
| 1 | Memcached | SET/GET in its isolated namespace; cache intentionally empty after restart |
| 2 | Node Exporter, Alertmanager, Prometheus | Metrics scrape over the private segment, historical query, and retained API silence |
| 3 | Loki, Alloy, ntfy | Real Alloy → Loki ingestion/query and persistent ntfy publish/poll |
| 4 | Grafana | Private viewer queries Prometheus through a signed provisioned datasource |
| 5 | MariaDB | Verified TLS, scoped roles, and retained SQL fixture |
| 6 | SearXNG | Authenticated queries against a read-only synthetic corpus |

The original runner in this guide covers waves 1–4. See [Guest custody and continued waves](appliance-custody.md) for waves 5–6 and newer focused tests.

These fixtures have no public listeners. Caddy retains guest loopback; other daemons either have no peers or use a shared internal segment. The recipes reflect narrow appliance functionality, not canonical production TLS, roles, federation, mail delivery, or browser/Android coverage.

## ABI and state

The checked `p0-debian13-amd64.json` profile still emits byte-compatible ABI 1 bundles. Schema-2 profiles emit ABI 2, including the entire typed selection and dependency closure inside the signed manifest. The compiler and runtime use the same deterministic renderer; runtime rejects an unexpected generated unit/network, artifact, or file. Typed process recipes admit non-root image executables, bounded direct argv, signed read-only config, and a fixed per-service state slot, not shell commands, host paths, environment assignments, or arbitrary unit/Podman directives. Startup/update performs bounded in-namespace protocol checks before committing the site pointer. These are readiness checks, not continuous typed service health monitoring.

A new ABI-2-seeded root uses an independent native overlay OCI cache on ext4 `P0SITE`; ABI-1-seeded roots keep VFS. Historical VFS is never opened as an overlay store. The cache is not authoritative state. Keep `/var/lib/p0/state`, the ownership records, bundle slots, and site UUID on `P0SITE`. Stateful owners must remain present with the same image and data contract on update; replacing them needs an explicit migration. Stateless services can be removed. The runtime can admit ABI 1 on a new root, but does not allow downgrading an already admitted ABI 2 site through update. Never try an ABI-2 site on an old runtime.

## Repeat the local proof

Use a newly built and reviewed Debian base tar, a private persistent `$out` with disk headroom, native guest KVM/OVMF, a new disposable trust key, and the tools in [the image guide](README.md). Keep `TMPDIR` on the work disk. No host Podman is needed. This example uses the complete four-wave fixture; run just the first N bundles for a smaller site.

```sh
umask 077
export TMPDIR="$out/tmp"
mkdir -p "$TMPDIR" "$out/oci"
graph=graph/appliance/p0-debian13-amd64
./gradlew --offline --max-workers=2 :compiler:slice:check :runtime:check :compiler:slice:installDist :runtime:installDist
python3 image/test-appliance-coverage.py   # PyYAML
printf '{"auths":{}}\n' > "$out/public-registry-auth.json"
jq -r '.services | to_entries[] | [.key,.value.source] | @tsv' release/p0-appliance-wave4.json > "$out/oci-pins.tsv"
while IFS="$(printf '\t')" read -r name ref; do
    skopeo --override-os linux --override-arch amd64 copy --src-authfile "$out/public-registry-auth.json" \
        --preserve-digests "docker://$ref" "oci-archive:$out/oci/$name.oci" || exit 1
done < "$out/oci-pins.tsv"
image/build-profile.sh image release/p0-appliance-wave1.json "$graph" "$out/oci" 1 "$key" "$out/w1" \
    "$base_tar" "$base_sha256" "$public_key" "$epoch"
for n in 2 3 4; do
    image/build-profile.sh bundle "release/p0-appliance-wave$n.json" "$graph" "$out/oci" "$n" "$key" "$out/w$n" || exit 1
done
python3 image/test-appliance-waves.py "$out/w1/p0-debian13.qcow2" "$public_key" "$out/new-proof" \
    "$out/w1/bundle" "$out/w2/bundle" "$out/w3/bundle" "$out/w4/bundle" --cold > "$out/proof.log" 2>&1
```

Each output has a `graph-inputs.json` receipt and `graph-inputs.sig` outside the runtime bundle. Verify them with `openssl pkeyutl -verify -pubin -inkey "$public_key" -keyform DER -rawin -in "$out/w1/graph-inputs.json" -sigfile "$out/w1/graph-inputs.sig"` (repeat for each wave); the receipt binds the profile, fragment/config hashes, selected image pins and manifest hash.

The runner uses one 2-vCPU, 2-GiB no-NIC VM at a time, fresh OVMF variables, a read-only release root, and a fresh 2–8 GiB source `P0SITE`. The first boot is release-only; subsequent probes inject diagnostic code, not state, through SMBIOS. Updates are verified signed bundles put into the offline inbox. `--cold` creates a separate encrypted backup and boots a new restored disk with no source disk or recovery key. Leave room for source, archive, and restored disk. Commands, manifest digests, serial logs, and witnesses are retained. The original ABI 1 cold-recovery path and its negative tests are separate; see [cold recovery](cold-recovery.md).

The exercised services are appliance projections, not fully qualified canonical deployments. The remaining ledger rows distinguish local engineering gaps (e.g. a bounded initializer or a local synthetic fixture), missing reviewed artifacts or external inputs, and archive limits. Marking a row blocked is not a claim that the service cannot be integrated.

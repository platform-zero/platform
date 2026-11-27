# Wave 9 and the independent Notebook fixture

Wave 9 adds only `private-qbittorrent` to the exact wave-8 selection. The appliance launch overrides the LinuxServer init and executes the reviewed native binary as UID 10000. Its image, manifest, unit shape and state bindings are checked at compile time and admission. The daemon gets private P0SITE directories for its profile and downloads, `--network=none`, no published ports, a read-only container root and no capabilities. A root-only randomly generated local operator password is separate from the native password verifier; do not print it to a logged console. Native anonymous rejection of the preferences API is a startup check, not a complete access or transfer test.

The diagnostic attempts the same API with no session and after a wrong login, then authenticates and checks the effective forwarding, discovery, host and CSRF settings. A disposable second process using the same pin shares only the receiver's **loopback namespace**, uses separate guest `/run` storage, and puts a known synthetic file only in the seeder's mount. A trackerless `private=1` torrent and a single explicitly added numeric peer are used. Transfer requires an initial zero-progress receiver, real download counters and matching receiver disk bytes. No NIC, DNS, Internet trackers, public swarm, incoming host port, or host mount is used. A clean restart with no second peer tests the retained torrent and file independently of cold recovery.

`release/p0-jupyter-notebook-fixture.json` selects exact `private-jupyter-notebook` independently. It is not in wave 9 and does not select Hub, Caddy, or Worklane. The fixed UID-10000 projection starts JupyterLab with a generated site-owned token file and isolated workspace, without terminals or a published port. Use the guest operator boundary for the token; it isn't an argument or an image/bundle secret. The diagnostic must reject missing and wrong tokens, reject unauthenticated kernel creation, then use the authorized Contents and kernel APIs plus native WebSocket execution to save/read a synthetic notebook and obtain a fixed execution witness. It repeats against the same site after a clean reboot. This is one principal able to run code in the explicitly scoped container; it is not Hub tenancy, browser qualification, ingress or encrypted recovery.

## Measured admission

- Wave 9: sequence 9 manifest `bc69fc041b1f88de24f3067c34c1f2fc5ee3e59418e06fd208cce9ab54736466`, QCOW2 SHA-256 `05f143a2a7257842e68d3f72676c53f2ebd74d292bd38e2c402e037d487bd09f`. Release-only admission took 285.696 seconds; the 2,312.79 MiB SquashFS fit unchanged FAT32. No wave-8 pin changed. The 360-second harness deadline allows headroom for slower disk I/O without extending individual service readiness. `qbit-resume6.log` records diagnostics on that same release root and site: 403 anonymous, 401 wrong password, 204 valid login with a native session, and 131,072 trackerless bytes with receiver SHA-256 `fa43239bcee7b97ca62f007cc68487560a39e19f74f3dde7486db3f98df8e471`. A clean reboot reauthenticated and found the same complete torrent and file without a second peer. Earlier observer attempts hit missing guest `ip`, HTTP keepalive framing, a stale test-peer dependency, and assumptions about the old login API. The final observer uses `/proc` network checks, bounded native HTTP framing, a disposable external-namespace peer without a Podman dependency, and exact 5.3 response and cookie checks. Neither release configuration nor the native negative bar changed.
- Notebook: sequence 1 manifest `42904ddac70a452a28d60297bd1ad2e5e1d9d3d446fb038caf8ade2b9998008a`, QCOW2 SHA-256 `b95d5c7dfb4b121c270109d257a7285b18283c6ed0ee5f1219bf607c787e1241`. `notebook-proof3.log` records release-only admission, both strict token negatives, native execution witness `42`, and the same notebook after restart. Earlier probe attempts wrote the notebook but incorrectly assumed the API serialized cell source as one string; the final observer normalizes the nbformat representation without changing the authorization or execution checks.

## Repeat

Use the pinned base and disposable signing/trust pair in [the seed guide](appliance-seed.md). Build from exact Linux/amd64 OCI archives in an existing private workspace. The combined build and wave-9 proof needs 112 GiB initially (80 GiB reserve, 18 GiB build, 14 GiB subsequent one-site proof). The standalone Notebook proof budgets 6 GiB beyond the reserve; if running both proof fixtures concurrently, reserve both envelopes before provisioning or serialize them. Do not repeat prior cold proofs merely to run these additions.

```sh
umask 077
./gradlew --offline --max-workers=2 :compiler:slice:check :runtime:check :compiler:slice:installDist :runtime:installDist
image/build-profile.sh image release/p0-appliance-wave9.json graph/appliance/p0-debian13-amd64 \
    "$oci" 9 "$signing_key" "$out/wave9" "$base_tar" "$base_sha256" "$public_key" "$epoch"
python3 image/test-qbittorrent-ovmf.py "$out/wave9/p0-debian13.qcow2" "$out/wave9/bundle" \
    "$public_key" "$out/wave9-proof"
image/build-profile.sh image release/p0-jupyter-notebook-fixture.json graph/appliance/p0-debian13-amd64 \
    "$oci" 1 "$signing_key" "$out/notebook" "$base_tar" "$base_sha256" "$public_key" "$epoch"
python3 image/test-jupyter-notebook-ovmf.py "$out/notebook/p0-debian13.qcow2" "$out/notebook/bundle" \
    "$public_key" "$out/notebook-proof"
```

Cumulative direct seed uses a read-only QCOW2, fresh firmware variables, 4 GiB RAM, two vCPUs, and one 12 GiB P0SITE. The separate Notebook site uses 2 GiB RAM, two vCPUs and one 4 GiB P0SITE. Runners retain serial/identity/resource evidence and remove their temporary sites. See [the expansion queue](appliance-expansion-queue.md) for the full remaining inventory and native authorization review.

# Direct cumulative seed and offline custody

For the newer integrated proof see [cumulative wave 8](appliance-cumulative-custody.md). This page describes the wave-7 seed and the earlier standalone custody evidence.

`release/p0-appliance-wave7.json` adds Home Assistant to the twelve-service wave 6. Build it as **sequence 7** in a single standalone QCOW2, not as a guest inbox update. The fixture remains no-NIC and has no routed Home Assistant frontend or physical devices. DoneTick and Jellyfin are not selected. Worklane and archived Keykeeper remain excluded; `private-openbao` is the native compatibility identity.

The tested wave-7 bundle is about 1.76 GiB; the root SquashFS is 2,064.49 MiB and the final QCOW2 is 2,224,553,984 bytes. The current single ESP layout fits with no relaxed FAT32, archive, or runtime-store size limit. The first boot admitted the seed in 207 seconds. In the observed 12 GiB site, the complete retained fixture used 2,130,791 of 3,145,728 4-KiB blocks; the 4-GiB QEMU process reported a high-water RSS of 4,232,404 KiB. These figures do **not** imply that arbitrary future selections will fit. Recalculate before admitting another large artifact; if a single root member exceeds the bound, split the boot and immutable payload media rather than dropping services or bypassing verification.

## Disk budget and repeat

Use the same local disk for the private build, proof, and temporary files. Leave at least **80 GiB** available to unrelated workloads. This wave's repeat budget is **18 GiB incremental** for the build (including the staged root, media assembly and published bundle/QCOW2), then **38 GiB incremental** for the proof (three concurrent 12 GiB files in the worst case, plus 2 GiB for overhead). This includes the temporary restore inode; there is no second plaintext restore staging file. Require 136 GiB free before starting both phases conservatively. The proof independently checks for 118 GiB free before formatting and rechecks reserve before backup/restore. An already built root and bundle are included in used space, not charged again. Do not share the app's disk with a writable host mount or guess that sparse files will stay sparse.

With verified local OCI inputs and the pinned base/trust inputs from [the appliance guide](appliance-waves.md), use a fresh private directory, Java 21, and `zstd`:

```sh
umask 077
avail=$(df -B1 --output=avail "$out" | tail -1)
test "$avail" -ge $((136 * 1024 * 1024 * 1024)) || exit 1
image/build-profile.sh image release/p0-appliance-wave7.json graph/appliance/p0-debian13-amd64 \
    "$oci" 7 "$signing_key" "$out/wave7" "$base_tar" "$base_sha256" "$public_key" "$epoch"
python3 image/test-appliance-seed.py "$out/wave7/p0-debian13.qcow2" "$out/wave7/bundle" "$public_key" "$out/proof"
```

The runner uses 4 GiB guest RAM, two vCPUs, fresh OVMF variables, a read-only QCOW2, and an empty ext4 `P0SITE` provisioned only with its UUID. Native protocol witnesses run in separate diagnostic boots. It compares reboot and restore witnesses, authenticates the age archive into a distinct inode before publishing, and does not attach the source disk or archive in the restored guest. It cleans only its own scratch (raw disks, disposable archive and archive identity) and preserves the logs, receipts, image and signed seed. Use the separate [cold-site procedure](cold-recovery.md) when the archive itself is a retained output.

## OpenBao scope

The signed [standalone OpenBao profile](../release/p0-openbao-fixture.json) binds its local initializer to the exact reviewed OCI. The initializer prepares a localhost TLS identity and persistent single-node Raft data directory. It does **not** initialize Raft, generate secret shares, unseal it, or install a root token. Release-only readiness verifies the native TLS seal-status response; a sealed server is not evidence that callers can use KV. No listener, dev server, token, OIDC issuer, or UI is published to the host.

For an isolated functional/cold proof, build that profile at sequence 1 with the same build command, then run `python3 image/test-openbao-ovmf.py "$root" "$bundle" "$public_key" "$new_work"`. Budget 8 GiB after the build and the same 80 GiB reserve; serialize it behind the wave-7 proof unless both simultaneous envelopes fit. It uses a private QEMU virtio-serial socket only in diagnostic boots. The socket carries verified guest-loopback TLS requests and responses, not credentials in SMBIOS, the serial log, disk attachments, or shell argv. The runner holds disposable Shamir shares and scoped app token in host process memory, separate from the age identity; no production quorum or custodian independence is implied. The native initial root token is used transiently for policy setup and then revoked. The standalone proof passed verified TLS, the 2-of-3 threshold, local Raft leadership, scoped cubbyhole writes and denials, and cold restore with the same witness. The restored release boot remained sealed; the separate diagnostic then used two off-guest shares. A custom KV-v2 mount attempt returned HTTP 500 and is not credited. No OIDC was tested.

## Missing PostgreSQL/Timescale inputs

The `postgres-timescale` graph identity is pinned to a historical **private-development** r4 OCI in [`release/forgejo-pg-v2-development-inventory.json`](../release/forgejo-pg-v2-development-inventory.json). Exact manifest `sha256:a124e99c35c9a6ae7f6cfccb5db1bd51dfc024bacd957fee8848c82d7ff31919`; config ID `7cd945ac49388b3a008caee3fa77599bfc7901dbdda9ff6746562af82c49793c`. No matching OCI is in the permitted input directories and the inventory names a localhost registry, not an anonymous source. Public Timescale source commit `4fa2a7c6b579171a1a8966fd87a0d4189ebab43b` and the pinned PostgreSQL base are not equivalent to the OCI. The reviewed [Containerfile](../graph/components/postgres-timescale/oci/Containerfile) consumes a frozen context of DEBs and source. The [builder](../scripts/build-timescale-image.py) captured the native APT indexes and downloaded packages, then generated `inputs.json` and `inputs.sha256`; the [r4 wrapper](../scripts/build-timescale-r4.py) also requires preceding reconciliation/build receipts in the historical acquisition directory. These are not vendored inputs. Replaying live apt resolution or selecting a stock Timescale tag cannot substantiate the pinned bytes, and the historical wrapper is tied to prohibited host paths/Podman.

Public inputs acquired and checked: the Timescale commit archive (download SHA-256 `a5710c0232e7faf393ce618957ed7ff9e7fe4dd0cb1875938751816a5c7ec9a9`), the exact Linux/amd64 PostgreSQL base `sha256:2cd2c0f809604aaeff6f0ec8f40aecbd025613107561015c69369a1a7f1d3416` (config and all 14 layers verified), and `postgresql-server-dev-17=17.11-1.pgdg12+2` (SHA-256 `007cb38813dc9277edc1ee2e6f1efbed25f3078c6a89f0d9bc02212efefc367e`, matched a PGDG package index verified with the base image's key). The downloaded PGDG index was signed at 10:00 UTC on 2026-11-27, after the 09:49 UTC repository checkpoint that already recorded the built r4 image. It is not the original acquisition index. The remaining compiler/toolchain versions and exact transitive package closure are not specified in the checked-in recipe. No rebuilt image was substituted for the pin.

Operator options: transfer the exact digest-preserving OCI plus its provenance into the permitted OCI directory, or provide the frozen r4 context/receipts for a disposable builder and review a new identity if its output differs. Do not conflate either option with the local work to generate a CA, provision schema/roles, or prove native Timescale functionality.

## Standalone Kopia diagnostic

The pinned Kopia OCI (`sha256:83d8bc7bce313dd8b2c17771b5f3f804e18e79ad7d7cc6bc994ff5872374794d`) passed a native CLI snapshot/restore diagnostic. A no-NIC guest generated a disposable password and synthetic file. Only the encrypted repository was exported from the clean source, then provisioned alongside the pinned public OCI on a new site. The fresh guest rejected the wrong password, verified 100% of the snapshot, and restored the original file digest from a read-only repository mount. The source disk was not attached and was unchanged. The test password travelled only on the private diagnostic socket and was not placed in the repository or in logs.

Run `python3 image/test-kopia-offline-ovmf.py "$root" "$oci/kopia.oci" "$new_work"` with a compatible read-only ABI-2 QCOW2 and 86 GiB available (80 GiB reserve plus 6 GiB test budget). This is a reference-product diagnostic, not signed appliance admission, service authentication/UI, or the production generation scheduler. It is independent of whole-site age.

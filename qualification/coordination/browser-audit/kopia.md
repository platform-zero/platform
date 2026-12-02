# Kopia — manual task; appliance WEB/BROWSER blocked by design

**Scoped manual native PASS.** `release/p0-qual-kopia.json` builds a one-entry UEFI image (no service, initializer, schedule or commissioning policy). Exact read-only QCOW2 SHA-256 `d05d18938debda79a042d99c854867599190a26ed1238e5b65fb0f751990ecf6`. This qualifies only the selected manual task, not a browser, server or the full appliance.

The explicit offline run used the shipped `kopia-task`: initialize one empty repository, snapshot one quiesced synthetic export, refuse duplicate initialization, remove the original export, then list and verify the same snapshot without accepting a wrong password. The original repository/password stayed distinct from the image; the password was held out of band and read through a fixed read-only test block device, not argv, logs or `P0SITE`. The original snapshot and repository were read again after a boot without commissioning policy. The independent age restore used a separate disk while the stopped original was fenced; the native task restored the original file bytes only to the restored disk. All boots proved clean ACPI unmount and shutdown and passed offline filesystem checks. A separate read-only review checked the original stopped disk and image hashes, all three receipts, and the recovered bytes. The earlier attempt stopped without an acknowledged witness because the serial framing did not match; it was not replayed.

| Receipt | SHA-256 |
| --- | --- |
| INSTALL | `0c1b005e00fb009006fc1bddbf39f868a91e16550825e2d97bad98b9ce85b39e` |
| No-policy reboot | `fbdd227ada85de6fab1982eef905306f6505bfa9cbebc3310bbc46bd7876ec6f` |
| Independent RESTORE | `ca6150bf5c51515b84ad3f95de65f708ce33014db65ea869c1f79c4158014083` |

Foreground harness: `image/test-kopia-manual-ovmf.py IMAGE IMAGE_SHA NEW_RUN --recovery-store STORE` under the exclusive disposable-VM lock. `image/tests/review-kopia-manual.py NEW_RUN IMAGE IMAGE_SHA` is offline and never opens the key or boots the case. No task or timer was installed in the shipped image. The sections below describe the separate, still-unqualified browser path.

**What ships.** `release/p0-canonical-full.json` selects `v3/kopia/r1`; `release/downloaded-candidate-inventory.json` pins upstream Kopia 0.23.1, manifest `83d8bc7bce313dd8b2c17771b5f3f804e18e79ad7d7cc6bc994ff5872374794d`. `graph/resources/fragments/v3/kopia/r1/task.json`, not the `repository status` process in `fragment.yaml`, controls lifecycle. `CanonicalGuestCompiler.compile` excludes tasks from the boot/ingress set; `packageTask` checks the OCI config and packages the launcher and repository volume. No Kopia unit, timer, HTTP listener or browser principal. The r10 policy declares `kopia.datamancy.net` **FOLDED** with no process. `GuestIngressWiring.selectedManifest` excludes it from serving routes; `GuestIngressInputs` retains the rebased `kopia.p0.home.arpa` static 503 from `canonical/r10/generated-caddy.json`. That response is not a user's authorization denial.

**What the suite measures instead.** `qualification/cases/manifest.json` has a historical `cases` row at `https://backup.datamancy.net/`, no Kopia `applianceCases` row. `qualified-runner.py:run` dispatches `runners/kopia-browser.py`; `appliance_browser` does not admit this key. The Java adapter expects a separately credentialed server: anonymous 401/403 on the snapshot directory or object; HTTP-authenticated Chromium follows `/snapshots/dir/<rootObjectId>`, clicks `manifest.json` and checks the downloaded hash. Not a signed-in outsider check. Its generation/snapshot/root/bundle/manifest oracle and `kopia-native.py:restore_admission` depend on host generation records, import markers and controller audits, not guest task state. Neither official server UI compatibility nor browser denial follows from a successful CLI recovery.

**Fixed (`suite defect`, historical adapter only).** Bound both requested URL and approved host to the declared authority before reading custody or launching tools; bound the INSTALL receipt to the invocation generation; reject a numeric `1` in place of a boolean denial. All three new rejection controls previously failed with `ValueError not raised`. From the worktree root:

```
python3 -B qualification/scripts/test_qualified_d03_adapters.py KopiaBrowserSurfaceTests KopiaBrowserAdapterTests
# Ran 8 tests — OK
```

Controls compare the public case/selection/task/route declarations and inject a fake Java executor, including a matching download oracle and negative observations. No network or appliance receipts.

**Outstanding — who can resolve what:**

- `product decision`: qualification/release owners must disposition the retained browser requirement against the manual-only contract. Keep it unmet, not passed or silently waived. Neither rebasing the historical URL nor supplying a UI identity would provide a serving application. No shared dispatch change proposed.
- `missing fixture/identity` / `needs live evidence` (manual path only): in a separately authorized native qualification, the site operator must hold the original out-of-band repository password. `graph/components/kopia/r1/kopia-task` requires guest root; disposable CLI runs as `10000:10000` with no network. **INSTALL:** empty private repository; explicit single init and snapshot of a quiesced staged export. Retain original snapshot/root ID, export digest and repository identity. Distinguish non-root refusal, duplicate init and wrong password from one another; none is a browser role. **No-policy reboot:** same repository and custody, no automatic task/init or replacement snapshot; read the original. **Independent RESTORE:** hold the stopped source, use a separate imported site/repository without init or re-snapshot. With original custody verify all files, restore original object to a new staging child and compare recovered bytes with the INSTALL digest; verify repository unchanged and wrong password refused. `smoke.sh` describes a repository-copy check, not independent site recovery. No original site, actors or recovered bytes verified here.

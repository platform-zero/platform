# qBittorrent — blocked before appliance browser admission

**Grade: selected source + synthetic harness controls only.** `release/p0-canonical-full.json` selects `v3/qbittorrent/r1`; `release/downloaded-candidate-inventory.json` pins LinuxServer `5.3.0_v2.1.2-ls485`, amd64 manifest `sha256:236a7a3a81a3706182ae1f12ee55aa3781c753963e680b2d9c8e55541686d0ce`. `qualification/cases/manifest.json` has historical HEADLESS/NATIVE and WEB/BROWSER workflows, no qBittorrent `applianceCases` entry. Stock WebUI, not a third-party remote or an official Android claim.

### What the owner can see

`qbittorrent/r1/fragment.yaml` starts `/app/qbittorrent-nox --webui-port=8080` with `/config` and `/downloads`. `QbittorrentRuntime.guestSiteInputs` sets the commissioned owner login, PBKDF2 verifier and operator's explicit legal-notice choice; DHT, PeX, LSD and UPnP off. The browser route is **`https://qbittorrent.p0.home.arpa/`**: r10 `manifest.yaml` / `generated-caddy.json` declare AUTH, and `GuestIngressInputs` rebases it onto the guest. First the original Keycloak owner passes the gateway; then the owner submits the separate application password to the stock form. Select the original torrent in the transfer list and see its completion **in that row**. Same-session hash-filtered Web API history and preferences corroborate the display; neither `fetch` nor a green bar proves file bytes or where they came from.

`qbittorrent-native.p0.home.arpa` is **not** that UI: only `/api/v2/*`, edge Basic for the commissioned login, Basic stripped before upstream, then native session required (`GuestIngressInputs.qbittorrent`, `image/tests/commission-observer.sh:verify_qbt`). Fully anonymous at the browser edge should need gateway login with no original data. Separately, an edge-admitted context **without an app session** should see the app login and be refused the original hash, with no name/hash disclosure. These are different denials. Single instance-wide native account, no per-torrent outsider role. Independent native user ACLs would be a `product decision`, not something to grant for a test.

### Required state across phases (not run)

- **INSTALL:** commission once. NATIVE, not Chromium, needs a distinct same-image seeder on the isolated transfer network, sealed trackerless private metadata, an initially empty receiver and an actual download. Bind original info hash, name `p0v3-original-private.bin`, length 131072, added time, metadata SHA-256 and target-file SHA-256. Fence the actual seeder before capture. Browser reads only after the executor selects the completed NATIVE observation and oracle by digest (`QualificationExecutionPolicy.predecessor`, `qbittorrent-browser.py:native_original`).
- **No-policy reboot:** same site, no new notice, credentials, import, peer or bootstrap. Fresh browser sign-ins must reopen the same row/history and repeat denial; native readback must still match the original target file, with peer absent. There is no reboot branch in the legacy adapter.
- **Independent RESTORE:** hold source stopped; import the entire authenticated cold P0SITE into a distinct isolated target. No `qbittorrent-config-init`, seeder or reseeding. Recheck target-only bytes and history, original actor and negatives through the restored private origin. Compare against the **INSTALL** native oracle/observation and original browser oracle, not a newly acquired torrent. Browser `a.startup` consumes controller isolation/initializer evidence; it cannot produce it or authorize source resume.

### Findings

- **Fixed — `suite defect`:** `qbittorrent-browser.py` no longer pairs a filename with a page-wide percentage. It clicks the exact filename and requires visible, exact complete progress in the same row. Reject name/hash disclosure in the denied page text as well as the API body. Check the native predecessor journey. Account for queued 5.3 transfers using the greater of persistent/session counters, never their sum (`docs/private-notebook-transfer-integration.md`).
- **Fixed — `suite defect` in the NATIVE dependency:** use the selected `204`/empty + single `QBT_SID_8080` wire seen by `verify_qbt`, not historical `200 Ok.` + `SID`. Structured add replies aren't evidence of import: require absent → exact, initially incomplete torrent on authenticated readback before peer enrollment. The target file digest must equal the sealed payload digest, not merely look like a SHA-256. These checks supply neither a peer nor a successful transfer.
- **Open — `missing fixture/identity`:** guest fixture/controller owner must supply admitted original-subject gateway and service-local handoffs and a guest-bound peer/read/stop actor. `QbittorrentPrivatePeer.withPeer/inspectPair/cold` describe a *host* graph; the selected guest fragment has no peer. The runner requests `INSPECT_PEER` while the host enum declares `ADD_PEER`; renaming an action or trusting a case-written stop digest does not implement inspection. Bind durable stop/absence to the same peer CID/netns, target and operation at capture; require new-target readback without a peer on recovery.
- **Open — `shared harness` (proposal only):** `a12_private.case_host` selects historical `torrents.datamancy.net`/role `torrents`; `limit_browser` admits one origin. The two fresh pages in `execute` assume immediate access to the app form; no gateway sign-in. Do not alias hosts, widen that shared allowlist or send the app password to the issuer. Once fixtures exist, coordinator can add only the qBittorrent key to `qualified-runner.py:appliance_browser`, binding the existing row/closure to a service-specific `execute_appliance_browser` lifecycle with exact guest app/identity origins, CA and source predecessor pins. Pin its helpers in the qBittorrent row only; leave other A12 callers and historical routing unchanged. The existing A12 native client likewise cannot substitute for Basic + app session on the guest native route.
- **Open — `needs live evidence`:** future admitted appliance owner must verify selected-image form/table/progress selectors, both auth layers, native transfer and fences, no-policy reboot and independent encrypted restore. Full-5's native session witness and Full-7's *separate component* transfer/cold copy (`qualification/docs/full-{5-witness,7-ui}.md`) are not current appliance predecessors or browser passes.

### Offline controls (repository root)

```
(cd qualification/runners && python3 -B -m unittest test_qbittorrent_browser_contract test_a12_qbittorrent_phase_contract test_home_phase_observability_browser.OriginalBrowserFaults.test_private_webui_same_hash_history_and_no_public_swarm)
```

9 tests, OK. Synthetic selector calls, predecessor generation/pins, wire/state and digest comparisons only; no Chromium, peer, network or private inputs. Isolated shared-dispatch control with deliberately invalid manifest pin (cannot reach an adapter):

```
python3 -B -c 'import runpy; f=runpy.run_path("qualification/scripts/qualified-runner.py")["appliance_browser"]; f(["--check-appliance-browser","qbittorrent--workflow--web--browser","bad-pin",*(["unused"]*8),"--no-effects"])'
```

Exit 1: `Unsupported case or missing disposable policy choice`, **before** manifest pin validation. No shared file changed; no admission or appliance receipt.

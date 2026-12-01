# Continue browser development from one checkout

Use `feature/p0-debian13-slice`. All 26 original worker tips, including the 20 resumed implementations, are ancestors of `dd1d310`. No worker checkout, session, or untracked scratch directory is required. Each merge preserves its worker tip as its second parent: `git log --first-parent --merges --oneline 9933c23..dd1d310`. The ntfy worker's pre-existing scratch was neither imported nor removed. The two overlapping documents retain the coordinator's newer [Wiki.js receipts](../../docs/appliance-wikijs.md#qualified-appliance-result) and [integrated Keycloak evidence](keycloak.md).

**At worker consolidation (`5682361`):** service drivers, changes to existing adapters, offline controls, handoffs and proposed shared changes. **What was not enabled:** new appliance cases, images, actors, routes, or live dispatch. Many handoffs say “not integrated”: the code is now in one Git tree, but a `.patch` or `.diff` in it is still a proposal, not a change to the compiler, guest, manifest, or transport that it describes. Wiki.js remains the sole independently qualified case on the current image. Do not reopen that site.

## Checked from combined source

Run these on Linux from a committed coordinator checkout, as a normal user. They exercise public source and disposable synthetic inputs only. Do not use `component.py fresh`, start services, or resume the board.

| Command | Observation at consolidation | Boundary |
|---|---|---|
| `bash qualification/coordination/browser-audit/check-consolidated-source.sh` | 187 Python tests (180 passed, 7 expected failures, none skipped), 172 Node tests passed, plus the Keycloak form control | Existing lifecycle, adapter and service checks. The expected failures document unintegrated or historical behavior, not successful denials. |
| `unshare --user --map-current-user --net -- bash qualification/tests/check_alertmanager_source.sh` | 17 passed with all three proposals applied to an archive of the merged tree | One native silence and original-state readback on three modeled boots. Updated the proposal's transitive pin and the test submit-button model; did not weaken the production form check. Not alert delivery. |
| `unshare --user --map-auto --map-current-user --net -- bash image/tests/private-browser-seafile/review-source.sh` | 24 source pins checked, 47 tests passed on the merged component source | Actual component caller/worker on modeled I/O. No component was launched; ordinary mapped UID plus subordinate IDs required. |
| `bash qualification/proposals/ntfy/check-candidate.sh` | 50 passed; both shared patches applied to the committed merged tree in private scratch | Uses private user/mount/network namespaces, synthetic authority and cache. Not stock SPA or native/appliance evidence. |
| `unshare --user --map-current-user --net -- python3 -B qualification/coordination/browser-audit/test_jupyter_notebook_closure.py` | 21 passed | Notebook overlay using the harness's **pinned earlier Hub modules**, not proof that the final Hub and Notebook proposals compose. The Node child is a fixture, not a standalone test. |

The groups overlap; don't add them up as unique assurance claims. None is a VM, native service, or browser qualification run. Compilation of the full proposed release and independent review of every lane are still outstanding.

## Integrated since consolidation

| Service | Committed shared implementation | Admission / remaining evidence |
|---|---|---|
| [ntfy](../../proposals/ntfy/README.md) | `b70f035`, `6d81990`, reconciled at `7322d82`. The check above now uses the selected adapter, fresh NTFY1 policy, mail bootstrap, custody and reader directly from HEAD. | No image/route pair admitted. The manual reader is the shipped interface; no claim about upstream Subscribe. |
| [Alertmanager](alertmanager.md) | `7322d82`. The no-effects v2 entry and phase driver checks run without a patch overlay. Shares the compiler, policy parser, mail, transport and case harness with ntfy. | Execution held. Tests read one original saved silence, not alert delivery. |
| [OpenBao](openbao.md) | `5c04eca` and follow-up controls. The existing WEB adapter enforces one-use CAS writes and recovery readback. Run `python3 -B qualification/coordination/browser-audit/controls/check_openbao_proposal.py` in an isolated user/network namespace. | No appliance selector or initialization authority. Ordinary boot stays sealed. |

## Planned recovery regression (not dispatched)

After the [first-start recovery key](../../../image/cold-recovery.md#planned-recovery-key-at-first-site-start) is implemented and the two-site and retry controls pass, requalify **Kopia → Keycloak → SearXNG → Wiki.js**, serially, against their previously passing image digests. Each gets a fresh site, no-policy reboot, and an independent encrypted restore without access to the original run directory. Preserve source fencing, original application assertions, shutdown/fsck and independent receipt review. Kopia still needs its separate original repository password. The four prior results are baselines, not evidence for the new key path.

## Next integration steps

1. Review the remaining paired dependencies (Hub/Notebook, Files/ONLYOFFICE, MAS/Element). [Seafile](seafile.md) already has its merged component source and operator-policy checks; a selected appliance entry is separate work.
2. Integrate other shared changes **one review unit at a time**. Most workers started on older coordinator sources. Use the per-service handoff for the proposal order and negative tests. Reconcile shared files semantically; do not concatenate patches or accept a worker's hashes over another lane's edits. Pair Hub with Notebook, MAS with Element, and Files with Office. Recheck legacy adapter consumers, the existing Wiki/Keycloak/Search path and original-state recovery after each shared change.
3. Keep the [owner decisions and holds](owner-decisions.md) intact. No integration step authorizes an appliance run, automatic consent, recovery write, or retry of an uncertain action. Future live work requires separate authorization and fresh receipts.

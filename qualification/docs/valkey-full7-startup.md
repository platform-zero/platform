# Valkey startup on the Full-7 graph

**Fresh guest result: Valkey ready; full commissioning did not pass.** On an independent blank P0SITE with the read-only Full-7 QCOW2 (`98ef9e085e16cd7b92759fd1c4b7621c86da01bdbbf471c12c2f65fd11e921ee`), one transient systemd drop-in applied the canonical renderer candidate's ordering. The previous [Full-7 boot](full-7-stall-analysis.md) had timed out starting Valkey, the only failed ancestor of 27 blocked units. Its logs do not identify which probe call failed.

The guest already schedules the selected internal network and container jobs after site preparation. Previously all 74 networks could compete for the local Podman store before Valkey's authenticated health check. On the shared-cache guest (`auth-gateway` directly requires `valkey`), `RuntimeQuadlets.renderGuest` now orders the other networks **after Valkey's start job**, including its real `ExecStartPost`. This gives the four networks it actually needs and the root cache daemon a head start. It does not attach Valkey to an extra network, require those networks to start, or propagate a failed Valkey start to unrelated jobs. They can be delayed until Valkey's job terminates. The renderer refuses this ordering if Valkey would itself need another selected process. The fragment's health principal, `PING`/exact `PONG`, retry window, image, consumers, storage and initializer identities are unchanged.

| Fresh commissioned guest, full 135-unit transaction | Observation |
| --- | --- |
| Valkey systemd state | `ready loaded active running success` |
| Valkey ready after site preparation | **11,230 ms** (systemd monotonic clocks) |
| Foreign network jobs | All **70** order edges present, all 70 started, **0** started before Valkey was ready |
| Service ACL, same running container | Anonymous `PING` → `NOAUTH`; health `PING` → `PONG`; health `GET` → `NOPERM` |
| Whole appliance | 12 ready daemons, 32 completed initializers, 15 failed, 40 blocked, 36 pending at snapshot; `timeout pending-jobs` |

This was a **diagnostic boot**, not a rebuilt-release lifecycle or a demonstration that the 27 downstream services now work. The auth gateway still had a waiting start job at collection. No reboot, restore, browser or Android case is counted. The timing shows the intended scheduling worked on this boot; it does not retroactively prove what caused the old timeout.

**Independent checks.** The full canonical bundle has the same 503 paths and image inventory. Among non-archive files only `units/p0v3-vm-valkey.container` changed; removing its 70 `Before=` lines reproduces the old unit byte-for-byte. The pinned Debian Quadlet generator produced all 209 service/network units, with an acyclic ordering graph, exactly four required networks for Valkey, and the gateway's hard dependency intact. A separate component run used the selected Valkey binaries and a newly rendered public ACL template in a no-uplink namespace: both denials and the authorized `PONG` passed; substituting a wrong health credential failed the witness.

**Rechecking.** Use `image/test-commission-ovmf.py` with a newly built canonical full image and a new site. Its observer now reports boot-relative preparation, unit-main and active-entry clocks. If the first Valkey probe misses, `guest-ready` records a fixed classification: deadline before container entry, deadline after entry, rejected native probe, or engine/exec error. Neither probe output nor credentials are logged. A ready full phase must also have exactly one `native valkey-acl verified` record; the observer requires actual server error status as well as denial text, so a successful `GET` returning a denial-shaped string does not count. The original failed disk is not retried.

# Supervise a disposable full-stack boot

Boot monitoring is local to the qualification host. It does not require changing the pinned image, enabling analytics, opening an additional port, or trusting a guest-supplied log message. It also runs during normal full-stack qualification.

To investigate startup without dispatching any clients, run as the operator with the approved commissioning inputs, a **fresh, private, operator-owned** scratch directory, and the expected image digest:

```sh
python3 -Bu qualification/full_stack/run.py --boot-only --sha256 "$expected_sha256" "$image" "$scratch"
```

The runner prints the timeline path at VM launch. In a second terminal on the same host:

```sh
tail -n +1 -F "$scratch/boot-site-1.jsonl" | jq --unbuffered -c 'if .event=="guest-sample" then {elapsed_s,starting,unchanged_s,changes} else . end'
```

- `elapsed_s` is host monotonic time since the timeline was opened, not wall time. The runner flushes every record. Before the observer is online, `waiting-for-sample` can include fixed firmware/kernel/console phase labels.
- `guest-sample` is a snapshot of the fixed service vocabulary in `boot-units.list`. `starting` maps each activating unit to `[substate, seconds_observed_in_that_substate]`. `start-post` is systemd's post-start phase; it is **not** a successful native health check. Durations are measured since first observation, not exact process start times.
- A heartbeat normally arrives about every ten seconds. `changes` shows sampled state transitions, not every systemd event; `unchanged_s` is time since the **whole vector** last changed. An unchanged unit can be doing work or retrying. `guest-sample-unavailable` means the observer responded but could not collect the state snapshot. `waiting-for-sample` means the host is still waiting; it is not a guest heartbeat.
- `guest-diagnostic` and `guest-failed` distinguish a failure category and the failed unit from a silent guest. Neither heartbeats nor host activity extend the absolute readiness deadline. Only `guest-ready` follows the guest readiness and commissioning checks. `shutdown-requested` and `shutdown-clean`/`shutdown-failed` are separate lifecycle events.
- The private timeline is diagnostics, not `evidence/result.json`. A boot-only run never qualifies a case, even when the guest is ready and shuts down cleanly. Do not export raw consoles, journals or the private handoff channel.

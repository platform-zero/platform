# Starting work on Platform Zero

Start in this checkout, not in a run directory or an archived worktree. The operator's current request supplies the task. If there is no request, there is no pending job to resume. Do not poll, acknowledge or replay historical queues on startup.

- **Build target:** a Debian VM. The product graph is in `graph/resources/fragments/`; use [the VM guide](image/README.md) for build/boot interfaces and [cold recovery](image/cold-recovery.md) for site disks. The old host controller is not the VM deployment path.
- **Verify state:** inspect the current Git branch, commit and working tree. Distinguish a passing offline check from a running service or a qualified image. [Qualification](qualification/README.md) documents an optional suite, not a launch order.
- **Historical evidence:** `docs/history/`, archived handoffs, old agent sessions, prior queues, run logs and the workspace's `.coord/` describe particular revisions or runs. Read a specific record when needed; do not treat “current”, “latest”, “approved” or “next” in it as today's status or permission. Preserve byte- and path-sensitive inputs used by tests.

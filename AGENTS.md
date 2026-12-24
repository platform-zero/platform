# Starting work on Platform Zero

Start in this checkout, not in a run directory or an archived worktree. The operator's current request supplies the task. If there is no request, there is no pending job to resume. Do not poll, acknowledge or replay historical queues on startup.

- **Build target:** a Debian VM. The product graph is in `graph/resources/fragments/`; use [the VM guide](image/README.md) for build/boot interfaces and [cold recovery](image/cold-recovery.md) for site disks. VM-only: the off-guest compiler lives in `compiler/src/main/`. Do not reintroduce direct-host installation or controller dependencies.
- **Development rebuilds:** When several services need work, try to stage and test one useful change per affected service in a writable development VM, then bring the working changes back into source for one rebuild. This is a preference, not a quota: never invent changes or delay a needed rebuild. Qualify fresh builds.
- **Verify state:** inspect the current Git branch, commit and working tree. Distinguish a passing offline check from a running service or a qualified image. [Qualification](qualification/README.md) documents an optional suite, not a launch order.
- **Historical evidence:** `docs/history/`, archived handoffs, old agent sessions, prior queues, run logs and the workspace's `.coord/` describe particular revisions or runs. Read a specific record when needed; do not treat “current”, “latest”, “approved” or “next” in it as today's status or permission. Preserve byte- and path-sensitive inputs used by tests.

## Before ending an autonomous work turn

Write a short note to disk in the current task's scratch directory before sending the final response. Record the concrete reason to stop, the evidence for it, and what remains. Read the saved note back and check it against the operator's current request. End only if the requested work is done, the operator asked to pause, no authorized work can proceed because of a demonstrated external dependency, or an actual execution limit prevents further work. If the note describes only an intermediate milestone, failed test, or routine engineering work, continue instead. A reason not to mark evidence as passing is not a reason to stop working. Do not put credentials in the note or treat it as a queue to resume without a new request.

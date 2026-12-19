# Platform Zero

[Start here for current development](AGENTS.md). Historical handoffs are not assignments.

The product graph is in `graph/resources/fragments/`. The Debian VM is the only deployment target. The compiler runs off-guest; there is no direct Linux host installation.

- [Architectural invariants and default OpenCodeReview rules](docs/architectural-invariants.md) — review the VM path against the affected application contracts.
- [Automated checks](docs/checks.md) — `./check list`, `./check doctor`, `./check offline` and `./check all-offline --json`. Missing dependencies and coverage drift fail the selected check.
- [Canonical Debian upstream pins: December 11, 2026](release/upstream-refresh-2026-12-11.json). [Qualification results](qualification/docs/upstream-refresh-2026-12-11.md) are tracked separately.
- [Bespoke upstream maintenance inventory](docs/bespoke-upstream-inventory.md) — local patches, adapters and image derivatives, their upgrade checks and removal criteria.
- [Build and boot the canonical VM pair](image/README.md) — off-guest selection and rendering, UEFI QCOW2 root and separate `P0SITE` disk.
- [Cold backup and restore](image/cold-recovery.md).
- [P0 Workplace implementation plan](docs/human-agent-interface.md) — proposed companion VM, persistent Worklane identities and native service clients.
- `compiler/src/main/`: canonical fragment validation, guest process planning, Quadlet rendering and packaged templates. Run `./gradlew --offline check` with Java 21 for the compiler tests and artifact boundary check.
- `graph/components/`: OCI recipes and native [OpenBao operator examples](graph/components/openbao/README.md).
- `qualification/`: separate [full-stack Acceptance suite](qualification/README.md). A two-service VM smoke is not full-stack qualification.
- [Retired slice evidence](docs/history/retired-vm-slice/README.md): the old parallel service catalog, compiler, ABI bundles, and guest JVM runtime are no longer the VM build path.

The old host controller is available only in Git history. See [historical navigation](docs/rapid-completion.md); previous results do not grant execution or deployment authority.

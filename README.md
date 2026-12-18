# Platform Zero

[Start here for current development](AGENTS.md). Historical handoffs are not assignments.

The product graph is in `graph/resources/fragments/`. The Debian VM is a deployment target of the canonical graph compiler, not a separate catalog of service implementations.

- [Canonical Debian upstream pins: December 11, 2026](release/upstream-refresh-2026-12-11.json). [Qualification results](qualification/docs/upstream-refresh-2026-12-11.md) are tracked separately.
- [Bespoke upstream maintenance inventory](docs/bespoke-upstream-inventory.md) — local patches, adapters and image derivatives, their upgrade checks and removal criteria.
- [Build and boot the canonical VM pair](image/README.md) — off-guest selection and rendering, UEFI QCOW2 root and separate `P0SITE` disk.
- [Cold backup and restore](image/cold-recovery.md).
- [P0 Workplace implementation plan](docs/human-agent-interface.md) — proposed companion VM, persistent Worklane identities and native service clients.
- `compiler/compat/`, `compiler/graph-core/`, `graph/planning/`, `runtime/compat/` and `src/`: shared graph and controller source, including the canonical fragment-to-process and Quadlet rendering paths. The guest does not compile graphs.
- `graph/components/`: OCI recipes and native [OpenBao operator examples](graph/components/openbao/README.md).
- `qualification/`: separate [full-stack Acceptance suite](qualification/README.md). A two-service VM smoke is not full-stack qualification.
- [Retired slice evidence](docs/history/retired-vm-slice/README.md): the old parallel service catalog, compiler, ABI bundles, and guest JVM runtime are no longer the VM build path.

The older controller distribution and its historical release/activation records are distinct from VM deployment. See [historical navigation](docs/rapid-completion.md); previous results do not grant execution or deployment authority.

# Platform Zero v3 — platform

This Kotlin repository contains the authoritative product graph, typed assembly,
owned runtime lifecycle, qualification integration and local backup/restore machinery.
Source implementation and historical component evidence are not full-stack qualification.

## Source and specifications

- `graph/`: authoritative resources, component OCI recipes and native OpenBao examples.
- `compiler/`: off-guest full-selection compiler; `compiler/slice/` separately compiles and signs the Debian 13 Caddy/Valkey slice.
- `contracts/`: separate unit-interchange and signed appliance-bundle contracts.
- `runtime/`: guest slice admission and update, with the legacy inspect command; no graph or qualifier dependency.
- [`image/`](image/README.md): Debian 13 BIOS QCOW2 root assembly, separate site disk, and signed bundle update instructions.
- `qualification/`: optional full-stack Acceptance suite for the separate controller. Its historical release criteria and evidence are not P0 VM prerequisites or approval.
- The root build still assembles the legacy controller from `src/` and `*/compat/`; it is not the appliance guest runtime.
- `release/`: selected source inventories and provenance; not proof of native readiness.
- [OpenBao secrets UI and CLI](graph/components/openbao/README.md): native access model, policy examples and offline checks. No standalone Keykeeper checkout is required.
- [Qualification interface documentation](qualification/docs/automated-qualification.md).
- [Historical completion navigation](docs/rapid-completion.md).
- [Historical blocker navigation](docs/operator-blockers.md).

## Validation

The default source suite must remain host-independent. Live read-only and effectful tests require separate
explicit task selection, opt-in, declared context and current authorization; leaked
integration flags must not enable them in ordinary `test`/`check`.

Do not execute examples from historical documents as an active runbook. Preserve
uncertain results, original artifact bytes and current ownership. Documentation and test flags do not grant runtime permission.

## Historical README

The previous README is preserved byte-for-byte in
[the historical archive](docs/history/workspace-hygiene-20261118/platform-README.md).
Its “current/latest”, missing-feature claims, fleet counts and command examples are
old checkpoint context, not current tasks. Relative links in that verbatim archive
retain their original `platform/` base.

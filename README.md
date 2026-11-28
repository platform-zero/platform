# Platform Zero v3 — platform

This Kotlin repository contains the authoritative product graph, typed assembly,
owned runtime lifecycle, qualification integration and local backup/restore machinery.
Source implementation and historical component evidence are not full-stack qualification.

## Source and specifications

- `graph/`: authoritative resources, component OCI recipes and native OpenBao examples.
- `compiler/`: off-guest compiler; `compiler/slice/` builds the selected appliance bundle.
- `contracts/`: unit and bundle formats.
- `runtime/`: starts and updates the selected services inside the guest.
- [`image/`](image/README.md): Debian 13 UEFI QCOW2 assembly and separate site disk.
- `qualification/`: standalone Acceptance suite and historical release evidence; not a prerequisite for the appliance.
- The root build still assembles the legacy controller from `src/` and `*/compat/`; it is not the appliance guest runtime.
- `release/`: selected source inventories and provenance; not proof of native readiness.
- [OpenBao secrets UI and CLI](graph/components/openbao/README.md): native access model, policy examples and offline checks. No standalone Keykeeper checkout is required.
- [Qualification interface documentation](qualification/docs/automated-qualification.md).
- [Historical completion navigation](docs/rapid-completion.md).
- [Historical blocker navigation](docs/operator-blockers.md).

## Validation

The source suite and live integration tasks are separate. Select the live tasks explicitly when you want to exercise a VM.

Do not execute examples from historical documents as an active runbook. Preserve
uncertain results, original artifact bytes and current ownership. Documentation and test flags do not grant runtime permission.

## Historical README

The previous README is preserved byte-for-byte in
[the historical archive](docs/history/workspace-hygiene-20261118/platform-README.md).
Its “current/latest”, missing-feature claims, fleet counts and command examples are
old checkpoint context, not current tasks. Relative links in that verbatim archive
retain their original `platform/` base.

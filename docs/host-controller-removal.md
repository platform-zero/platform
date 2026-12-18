# Remove the Linux host controller

**Decision: VM-only.** Remove the direct-host product in one change. No compatibility module, alternate build, command aliases, host migration, recovery support or archived executable copy. Git history is enough. This is a repository cleanup, not an instruction to modify a machine or site disk.

## 1. Capture the VM baseline

- Record the starting commit and compare against it outside the product tree. Save the current guest test results, selection outcomes and representative bundle manifests (paths, modes and hashes). Include initializer IDs, rejected inputs and operator export.
- Use the `e5c656c` investigation as a guide: the prototype kept 68 Kotlin files unchanged and extracted portions of 51. Review changes since then. Neither the prototype nor a line count is a deletion list.

## 2. Make the VM compiler the only product build

- Keep one canonical graph in `graph/` and one off-guest Kotlin compiler in `compiler/`. Keep the active `:compileCanonicalGuest` and `:exportOperatorProfile` tasks, their inputs and build locking. Point them directly at the compiler, not the controller classpath.
- Extract the image records, process and volume models, graph validation, ordering, application configuration, pinned route readers, guest Quadlet renderer and templates. Remove host fields and execution branches rather than stubbing them. In particular, guest validation must not resolve `GenerationRuntime.BASE`.
- Move required resources out of `runtime/compat/`. Preserve reviewed graph bytes and required resource paths. Update direct readers, sealing scripts, offline rebuilds and profile packing together. Keep Services, Workplace and Qualification working; do not redesign them in this change.

## 3. Delete the controller and its footprint

- Delete the platform `MainKt`, host distribution, direct Podman/systemd installation, credential provisioning, generation state, reconciliation, host backup/restore, release activation, rollback and host-specific security profiles. Remove the obsolete lock-based `:compiler` application and its `:contracts` bundle code after extracting shared declarations.
- Remove controller-only Gradle tasks, packaging, dependencies, provenance, scripts, schedules, fixtures, tests, symlinks, release inputs and instructions. Remove empty compatibility trees. No excluded source sets, disabled tests or forwarding wrappers.
- Remove controller calls from qualification, including Kopia, Planka, backup/restore and RSS adapters. Port useful VM assertions to VM drivers; delete host-only cases and update manifests and inventories. Do not count removed checks as passes. Retain independent VM checks, historical evidence and byte-sensitive inputs still consumed by tests.
- Update the README, contributor guidance and active design documents to say VM-only. Keep native guest lifecycle, `P0SITE` cold recovery, `P0WORK`, image builders and diagnostic tooling. Host-side VM tools are not the host controller.

## 4. Verify the cut

- From a fresh checkout, run the compiler and qualification checks, guest tests, image and Workplace checks. Inspect build outputs and active callers: no controller classes, distribution, host commands, old installation paths or dangling links. Add a build check preventing the dependency from returning.
- Repeat the 134 guest tests, 80 selection comparisons and synthetic bundle/refusal checks from the investigation. With pinned OCI inputs, compare pair, full, direct/SSO, Workplace, lane-review and domain/operator outputs, including packed templates, installed drop-ins and initializer plans. Investigate drift; never rewrite site journals to force a match.
- On disposable VMs verify commissioning, denied access, persistent writes, reboot without initializer replay, independent cold restore and Workplace access. Report offline, real-image and boot results separately; mark anything not exercised as unverified.

**Done:** the VM product builds and operates without any host controller source, binary or runtime state. There is no supported or hidden path to install P0 directly on Linux.

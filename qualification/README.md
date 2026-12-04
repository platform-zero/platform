# Optional qualification suite

The Playwright and Android test suites have been removed. The checkout does not run a browser or emulator to qualify the VM. Earlier UI results apply only to the images recorded in those runs; the old harness and instructions are available at Git revision `c4326ad`.

## Which cases apply to the guest?

From the repository root, run `python3 qualification/scripts/guest-case-inventory.py` (or add `--json`). It matches fragment product IDs against the native manifest and checks declared phases and referenced files. The current full selection matches 38 of 40 entries; 25 of those 38 declare both phases with referenced files. **A declaration is not an execution result.** A native journey that needed browser interaction has no implemented phases; a consumer that requires a browser-produced original cannot substitute new data for it.

Huly, identity onboarding, Jupyter Notebook, JupyterHub, Keycloak and OnlyOffice have no implemented native phases: each requires an original observation from a retired browser case. Their evidence readers are retained; they do not generate replacements.

The compatibility image recipe still pins its original client launcher and tool inventory by digest. These are provenance inputs, not a VM test entry point. The host refuses non-native client launches before provisioning a container and grants no KVM device. Historical receipt readers and tests of evidence integrity remain.

The controller's historical full-stack completion requirements are not reduced to grant a pass to the remaining suite. The VM build, boot and recovery checks are independent: see [the VM guide](../image/README.md) and [cold recovery](../image/cold-recovery.md).

## Offline checks

Run `./gradlew --offline check` from `qualification/` with Java 21 and the Gradle dependencies cached. These unit and contract checks do not qualify an image. Keep credentials and recovery inputs outside Git; no operator account or MFA device is required for the offline checks.

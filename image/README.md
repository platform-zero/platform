# Debian appliance image

The guest payload will use `:runtime:installDist` and a separately admitted site bundle. Do not copy a source checkout, the root compatibility distribution, the compiler distribution, or the qualification distribution into the guest. Component OCI recipes live under `graph/components/*/oci`, not here.

There is no QCOW2 generator or bootable appliance in this revision. The v1 unit-bundle reader is inspect-only; it cannot install services or authenticate an update.

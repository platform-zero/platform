# Qualification inputs

The remaining native checks use the manifest in `cases/manifest.json`. A declared phase, a historical receipt or a pinned artifact is not evidence that the current image passed. See [the qualification guide](README.md).

Keep credentials in explicit protected per-case inputs, never ambient shared tokens, chat or Git. Do not use production accounts, operator MFA devices or existing site state for a disposable test. Original-state recovery requires the original independently held inputs, not regenerated fixtures.

The former browser and Android harness inputs and operating instructions are historical (`c4326ad:qualification/INPUTS.md`); they do not apply to this checkout.

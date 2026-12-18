# Qualification inputs

Use the [VM journey registry](journey_core/README.md) and the reviewed image and client inputs named by the selected VM runner. A declared phase, a historical receipt or a pinned artifact is not evidence that the current image passed. See [the qualification guide](README.md).

Keep credentials in explicit protected per-case inputs, never ambient shared tokens, chat or Git. Do not use production accounts, operator MFA devices or existing site state for a disposable test. Original-state recovery requires the original independently held inputs, not regenerated fixtures.

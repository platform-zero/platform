# Native controller evidence

This is an interface summary for the host controller, not a VM launch procedure or a client test plan. The [native manifest](../cases/manifest.json) declares phases and assertions. The [completion contract](completion-requirements-v2.md) describes how those declarations relate to candidate identity.

- **Before effects:** bind the case, candidate, generation and phase to a fresh journal intent. Keep the private per-case context, inputs and expected journal head outside Git. Do not retry an uncertain mutation as though it failed without effect.
- **Execution:** the controller selects the declared adapter and supplies only its scoped inputs. A result must contain the invocation identity, phase-specific assertions, and paths and digests for real protected artifacts. A zero exit, missing result or synthetic unit fixture is not a completed journey.
- **Verification:** rehash the result and evidence before accepting a phase. A restore must refer to the verified original installation, on a distinct target. A changed input, incomplete record or broken chain is not a pass.
- **Release:** a single phase or case is not a release decision. Whole-trial verification, journal consumption and activation are separate controller operations. Nothing here grants deployment authority.

For runnable offline checks use the [qualification guide](../README.md).

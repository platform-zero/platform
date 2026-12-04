# Controller completion contract

The controller's versioned policy and a candidate's exact inventory, manifest and runner bytes identify its acceptance definition. `CompletionRequirements` defines the semantic assertions; `Coverage` validates case declarations and input files. Old candidate results must be evaluated with the definition that produced them. Editing documentation does not change a release gate.

In the [native manifest](../cases/manifest.json), `implementedPhases` describes available code, not execution. INSTALL and RESTORE have separate assertions. A missing phase is incomplete; checking a new object after restore cannot prove the original one survived. Private case inputs must be scoped to the caller and must not be written to diagnostics.

The 57 native declarations describe diagnostics. Even if every declared assertion passes, the production whole-trial evaluator refuses release qualification and activation from this definition. See the [native qualification guide](../README.md) for the available checks.

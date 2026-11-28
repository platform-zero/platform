# Platform Zero v3 — automated qualification

## Optional full-stack suite

This is the separate controller's Acceptance suite, not a dependency of P0 VM
build, boot, update, or recovery. Its criteria and historical results do not
approve the current appliance. This README describes interfaces, not assignments.

The manifest and [completion requirements](docs/completion-requirements-v2.md) describe
57 targets / 107 variants across native, browser and Android journeys. Declarations,
adapter files, APK pins and zero exit codes are not functional success. The qualified
runner binds actual invocation/assertion artifacts, original restore oracles, selected
client provenance and scoped credentials. See [qualification interfaces](docs/automated-qualification.md)
and [release criteria](RELEASE.md). Determine current gaps from source-bound evidence, not old README checklists. The logical Keykeeper case now selects the
[private native OpenBao UI and CLI](docs/native-bao-acceptance.md), not the legacy server. The `keykeeper` case ID is retained for evidence compatibility; its [native policy examples](../graph/components/openbao/principals-v2/) live in the product graph. Running the current reference tests does not require the archived repository.

## Test categories

Java 21 `test`/`check` are
host-independent unit/mock checks; their results are not service journeys. Coverage
reports are optional diagnostics. Live tasks are separate and never enabled by a
leaked environment variable in the default suite.

| Optional task | Target and inputs |
|---|---|
| `realWeb` | Public-network diagnostic against `https://datamancy.net/`, not a product journey |
| `sandboxWeb` (legacy diagnostic; not the selected Bao journey) | Disposable loopback Keykeeper test server and scoped fake sandbox credentials |

Neither task runs as part of `test` or `check`. Choosing a task selects a
diagnostic; it does not authorize work against the target.

Credentials must use explicit protected per-case inputs, never ambient shared tokens,
chat, or Git. Genuine local decryption and isolated original-state recovery are required
for counted cycles. Independent offsite custody is not implied by local recovery.

## Historical evidence

The previous README is preserved verbatim in
[the archive](docs/history/workspace-hygiene-20261118/README.md). It contains dated
component results, gaps and command examples, not active assignments. Its relative
links retain their original `acceptance/` base. Use [input guidance](INPUTS.md) for
requirements, not to infer that historical missing keys or APKs are still missing.

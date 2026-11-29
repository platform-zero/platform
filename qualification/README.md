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

## Which cases apply to the guest?

Run `python3 qualification/scripts/guest-case-inventory.py` from the product checkout (or add `--json`). It joins the selected fragment **product IDs** to the existing manifest; it does not run an adapter or count a systemd unit as an application test. The full selection currently has 40 direct matches for its 42 entries, with 88 variants. Of these, 87 declare install and restore and have the referenced files. Portal and the Keycloak auth gateway have no direct manifest case. The OpenBao native case does not declare both phases; the separately named Bao UI/CLI journeys are not silently counted as a pass. Cross-product recovery and other suite targets stay visible in the JSON output but aren't extra guest services.

For this appliance run the [fresh-site/reboot/cold-restore witness](../image/README.md) and the appropriate native, real-browser and client journeys against **disposable** site state. A case written for the old controller's origins, accounts or resource acquisition is not VM coverage until run with the actual private VM bindings. Never use the operator's account, MFA device, or production credentials to fill those gaps.

The JSON inventory includes the exact install and restore assertion lists per variant. [Guest journey prerequisites and gaps](docs/guest-journey-gaps.md) explains which transports, identities, native predecessors and clients are still needed product by product. Neither document is a pass ledger.

The [scoped appliance Playwright result](docs/appliance-playwright.md#qualified-appliance-result) qualifies the Keycloak browser row through its declared v2 runner and adapter: real owner profile and anonymous denial on INSTALL, no-policy reboot and independent RESTORE. This is **1/26 browser cases**; it does not qualify other services or the full release. Use the report's image and receipt hashes to identify the tested run, not just the admission command. [SearXNG](docs/appliance-searxng.md) also has appliance dispatch; its original owner's gateway callback returned 500 before search, so it is not another pass.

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

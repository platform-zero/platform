# Product evidence matrix

```sh
./check matrix
./check matrix --product seafile
./check matrix --product donetick --ocr
./check matrix --json > /tmp/p0-matrix.json
```

This is a read-only review tool, not another test runner or a qualification gate. It calls `./check list --json` in a separate process and reads the canonical full release, journey plans, provider contracts and Workplace manifest. It never searches for past runs, starts a site, logs in, or writes to the checkout. Use `--product workplace` for shared controls; native Workplace actions appear under the corresponding products (Matrix under Element, Stalwart under mailserver).

To inspect a fresh qualification series, use `./check matrix --series "$RESULT_JSON" --series-sha256 "$RESULT_SHA256" --image-sha256 "$IMAGE_SHA256" --json`. Supply the independently recorded digests, not values copied from the report. This checks current runner and plan bindings, ten consecutive distinct clean installations and the complete ordered inventory on each. Private Services receipts (schema 4) additionally require the bound Android digest and every ordered gateway, template, clone and application event with the original site completion. Same-link receipts (schema 3) require their separate TLS transport evidence. The legacy `--pair` and `--pair-sha256` spellings use the same gate. Private and same-link results only populate their own profile. A diagnostic cannot be combined with a series. The deployment gate still requires same-link evidence. The matrix never issues release credit.

## Persistence review

`./check matrix --state workplace --product workplace` adds the [persistence inventory](persistence.md), including P0WORK. Use `canonical` or `full-sso` for a Services-only selection. Unlike the default read-only view, this opt-in mode runs an offline Gradle planning task and can update normal build outputs and caches. It does not acquire OCI archives, inspect a disk, run suites or change evidence status.

## Reading the result

- A fragment and its digest identify a declaration. The JSON case scope gives the driver and contract digests, fixture, roles, route and roster where the planner supplies them. These are implementation **references**, not proof that the compiler emitted the intended configuration, that the guest installed it or that the driver worked. Provider checks are listed once, not assigned to every consumer through raw graph traversal.
- Counts are **profile-specific requirements**, not unique features or test passes. The same action in a small fixture, integrated SSO, domain route and Workplace is not interchangeable. Includes each default profile, not every optional site, reader or idle variant. `disabled` is policy; `unsupported-direct` is a scoped exclusion. Denials are explicitly classified expectations; generic Workplace authorization does not by itself establish a negative test.
- `checks/guarantees.json` maps each subject to one related suite (or null), followed by proposed lifecycle questions. This is a curated starting point, not an exhaustive mapping or a claim that a policy requires persistence of every object. `unmapped` means no selected control. `not-supplied` means no result was provided; `not-selected` means the supplied run didn't cover that scope. Neither means failure.
- `--ocr` emits targeted questions. Return probes point to existing read-only checks, not run outcomes. DoneTick has an original completion digest and a database observer. For Seafile, look separately for an uncached original digest, retained read-only access, pre-capture revocation and outsider denial **after reboot and again after isolated restore**. A working share journey or a recovered disk cannot answer these questions.

## Optional current inputs

Use only reports from the current controlled run; keep the checkout and inputs stable. Supply exactly one file per type and its trusted SHA-256. Hashes bind bytes, **not** authorship, freshness or completeness of a dirty source tree. The registry digest is not an image digest. Keep the original report as the evidence of record.

```sh
./check matrix --checks "$REPORT" --checks-sha256 "$REPORT_SHA256"
./check matrix --diagnostic "$FINAL_JSON" --diagnostic-sha256 "$FINAL_SHA256" \
  --image-sha256 "$IMAGE_SHA256" --site-id "$SITE_UUID" --json
```

The first input is an execution report from `./check TARGET --json`, not a listing or preflight. The registry, revision, dirty flag, selection and case identities must match. The related suite status is separate from product status, even for a passing guest control. A failed suite does not attribute failure to each of its tests.

The second accepts only a final clean, disposable, private `integrated-sso` `diagnostic.json` from `qualification/full_stack/run.py` with the expected image, site, runner, plan and ordered cases. The report digest distinguishes attempts. `observed`, `failed` and `blocked` apply **only to that case**. The producer does not retain individual witness results here. No inference is made from progress logs, screenshots, domain diagnostics, Workplace summaries or integrity archives. This version has no importer for per-witness, installation, reboot or restore evidence; those stay unverified. A successful command means the report was generated, not that the system passed.

Run `./check registry` for offline matrix controls. If the matrix rejects input, start without optional reports, check `./check list --json` for registry drift, then verify the selected profile, pins and current plan. Do not relabel an old result to match a new checkout.

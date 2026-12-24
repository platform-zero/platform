# Journey profiles

`journeys/<app>/journey.json` owns behavior IDs, entry points, effects and required observations. Client code stays with the application. `journey_registry.py` matches those contracts to the selected graph. The 25 applications contribute 32 SSO client cases; `providers.py` checks 11 infrastructure contracts separately. A provider declaration, an offline test or a planned case is not a service observation.

For integrated plans, `providersNotScored.*.requiredBy` records independently expected journey and setup prerequisites, including `integratedConsumers` in `providers.json`. Do not infer these from raw fragment imports or follow every route on a shared proxy. `./check matrix --state full-sso --json` compares those minimum consumer bindings to the [resolved graph](../../docs/vm-decision-ownership.md); it does not award execution credit.

From the repository root, inspect plans without provisioning anything:

```sh
python3 -IB qualification/journey_core/plan.py integrated-sso
python3 -IB qualification/journey_core/plan.py integrated-domain seafile.phone-transfer
python3 -IB qualification/journey_core/plan.py small-sso --site scoped-arpa keycloak.return-after-idle
python3 -IB qualification/journey_core/plan.py integrated-sso --reads
```

`small-direct` and `small-sso` use the scoped app launchers. `integrated-sso` uses private forwards. `integrated-domain` uses the authorized same-link route for public names; operator services and RTC media stay private. The NIC-free terminal case runs last. `sites.json` supplies approved suffixes to the shared JS and Python endpoint adapters. A different name does not change a server's configured issuer, certificate or callback: use a matching fixture. Substitute sites cannot select release or live routes.

The shared guest handoff lives in `journey_core/guest.sh`. Browser clients share one pinned Playwright dependency; install it from the repository root with `npm ci --prefix qualification --ignore-scripts --no-audit --no-fund`. The VM build uses the same lock offline, not the checkout's `node_modules`.

## Services-local execution

See [Continuous Assurance](../../docs/continuous-assurance.md) for `fresh.py`, installed-service admission and independent observation. `integrated` uses the ordered Services case manifest. The separate [Workplace groups](../../workplace/README.md#native-worklane-integration) use `lane_group.py` and the shared native drivers on one disposable pair. `workplace.private` cannot use a search connector; `workplace.integrated` must use an explicitly authorized one. No driver may convert an unobserved case into a pass.

## One disposable install, no release receipt

Use the [full-stack prerequisites](../full_stack/README.md), a fresh private SSD scratch directory and a frozen runner. Example for the reviewed read-only managed-leaf image in isolation:

```sh
sudo -n --preserve-env=ANDROID_HOME,RTC_DRIVER_PYTHON unshare -n -- bash \
  qualification/journeys/livekit/private-lan.sh --full-stack-sso \
  "$image" "$scratch" "$apk_dir" --media-actors --elastic-base-gib 8 \
  --sha256 "$pin" --private-crl "$signed_der_crl" \
  --targeted-diagnostic --all-cases
```

Keep `--targeted-diagnostic`. For a focused rerun replace only `--all-cases` with `--case seafile.phone-transfer` or other explicit IDs. For an authorized domain diagnostic, replace `--private-crl ...` with `--public-domain "$bind_ipv4" "$public_ipv4" "$router_peer" --public-crl "$signed_der_crl"` after checking DNS custody and the baseline. Verify cleanup afterwards. A private forward with real TLS names is not domain-route evidence.

`diagnostic.json` records the single site's UUID, pin, runner and plan digests, selected behaviors, case outcomes and clean shutdown. Check each case and the exit status. `diagnostic-progress.jsonl` alone is incomplete. Never combine partial runs. The separate pair entry point is **not** a development fallback.

## Session checks

The [restricted read worker](repeat.md) prepares a disposable resource once, then reopens only its issued state, twice. Only DoneTick assignment and private Prometheus history have this contract. A reusable app readback does not make a whole journey repeat-safe. Keycloak's separate `return-after-idle` diagnostic requires the original realm session, natural expiry, password and OTP, and the same subject without another enrollment. It is not the consumer SSO case. `live-repeat` is plan-only; no live executor exists.

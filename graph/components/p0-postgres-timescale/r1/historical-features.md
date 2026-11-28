# Historical feature and dependency review

Scope: the reviewed canonical r10 graph, its exact v2/v3 provider and consumer fragments listed below, checked-in bootstrap/migration wiring, native Forgejo role probes, and the historical artifact recipe/smoke. This is a static review. It does not inspect undistributed database contents, existing customer clusters, or every migration embedded in the pinned consumer images.

## Definite incompatibilities

- The historical [`Containerfile`](../../postgres-timescale/oci/Containerfile) builds with `APACHE_ONLY=OFF`. The historical [`smoke.sh`](../../postgres-timescale/oci/smoke.sh) makes a hypertable, creates a Timescale continuous aggregate, explicitly refreshes it, registers and disables the aggregate policy, and checks aggregate data and policy metadata after a physical cold copy under `timescaledb.restoring=on`. The locked upstream source implements continuous aggregation and its policy API under `tsl/src/continuous_aggs` and `tsl/src/bgw_policy/continuous_aggregate_api.c`. The new Apache-only product cannot meet that historical functional contract. The replacement worker saw continuous aggregate creation and `add_retention_policy` fail with `feature_not_supported` under the Apache license. It demonstrated hypertable write/read, privilege checks and a synthetic logical dump/restore, not the historical aggregate/policy or physical cold-copy contract. TSL features such as columnstore/compression and aggregate policies are not provided; no r4 data-directory reuse was tested or approved.
- The historical [provider fragment](../../../resources/fragments/v2/postgres/r1/fragment.yaml) enables preload and `timescaledb.restoring=on` on its restore path. It exposes bootstrap administration through its TLS `db-admin` boundary and initializes local trust. The new appliance intentionally admits no network superuser, no local trust and no arbitrary provisioning shell. Existing DB init commands must be replaced by typed per-app initialization/migrations; a new graph edge alone cannot make them work. The new r1 is not a repair or repin of those declarations.

## Consumer inventory

| Reviewed fragment | What is actually required in the checked-in wiring |
| --- | --- |
| `v2/forgejo/r5` (`forgejo-postgres`) | Scoped PostgreSQL database and migrations. Native tests `scripts/test_forgejo_pg_roles_native.py` and `_r2.py` attempt `CREATE EXTENSION timescaledb` **as a denial**, not app functionality. Preserve that negative for any new projection. |
| `v3/planka/r2` | PostgreSQL database/account initialization and app schema/bootstrap; no Timescale-specific query or dependency beyond the provider/artifact edge found. |
| `v3/keycloak/r3` | PostgreSQL database/role and native app migrations; no Timescale call found. |
| `v3/synapse/r1` | PostgreSQL database/role and native app migrations; no Timescale call found. |
| `v3/matrix-authentication-service/r3` | PostgreSQL initialization and native app migrations alongside Synapse/identity integration; no Timescale call found. |
| `v3/firefly-iii/r5` | PostgreSQL plus app schema/migrations and separate importer/SSO dependencies; no Timescale call found. |
| `v3/mastodon/r5` | PostgreSQL migrations, accounts and RSS-related fixtures plus Valkey/Caddy; no Timescale call found in this revision. Historical data/dump adoption is explicitly unverified and must not be inferred from fresh migration. |
| `v3/sogo/r2` | PostgreSQL bootstrap and scoped SQL application tables plus Memcached/mail dependencies; no Timescale call found. |

**Decision:** no app beyond the PostgreSQL provider's own historical feature proof was found to require a proven TSL feature in the checked-in declarations. That absence is not a migration or compatibility result. Keep r4 unchanged and leave the entire eight-service batch unadmitted. Require explicit per-app opt-in, inspection/testing of native migrations in their exact pinned images, TLS/custody negatives, and a fresh reviewed SQL/restore pass. Any consumer depending on r4 continuous aggregates/policies, compressed data or other TSL functionality needs a separate product/license decision; it must not use this Apache-only provider as a substitute.

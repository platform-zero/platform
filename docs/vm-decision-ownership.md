# Who decides what runs in the Debian VM?

Offline investigation at `e5c656c` (working tree, including in-progress qualification changes). This follows `image/build-profile.sh` and the domain variant, not the historical host controller. It complements the compiler modularity proposal. No image or runtime was tested.

## A measurable disagreement

`qualification/journey_core/providers.py:63–102` reads raw full-release YAML and traverses it from each integrated journey. In `plan('integrated-sso')`, **31 of 32** journeys are reported in OpenSearch `requiredBy`, including `grafana.save-dashboard` (via Caddy). Caddy is the only raw fragment importing OpenSearch. Removing just that edge in an in-memory copy of the traversal inputs takes the count to **zero**. Schema 2 already removes that edge, its files and startup dependencies in `GuestIngressWiring.authEdge` (lines 43–58). OpenSearch can still be shipped as infrastructure; membership does not establish a journey dependency.

The reverse happens for PostgreSQL: none of the seven products in `GuestPostgres.apps` imports PostgreSQL in raw YAML. `GuestPostgres.project` adds the provider, initializer, role access and networks (except web-only SearXNG). For instance, the raw Grafana provider list is just Prometheus. Even an exact unit list including `grafana-db-init` does not establish edge parity. PostgreSQL is already transitively counted for all 32 journeys; the missing *direct edge* is not a missing journey count.

These are attribution problems, not evidence of false functional passes. The reports say `contract-only`, `providersNotScored` and `planOnly`. Keep the raw contract checks; distinguish **declared imports**, **effective deployment edges**, and **independently expected journey prerequisites**. Even a resolved graph cannot tell which other routes on a shared proxy a particular user action exercises.

Reproduce from the repository root without a VM (Python with PyYAML; edits only the process-local cached graph):

```sh
python3 -IB - <<'PY'
import sys
sys.path.insert(0, 'qualification/journey_core')
from providers import graph
from plan import plan
links, _ = graph()
def counts():
    p = plan('integrated-sso')
    print(len(p['selected']), len(p['providersNotScored']['opensearch']['requiredBy']))
print([k for k, deps in links.items() if 'opensearch' in deps], links['grafana'])
counts()
links['caddy'] = tuple(d for d in links['caddy'] if d != 'opensearch')
counts()
PY
```

## Decision boundaries

Kotlin filenames below refer to `compiler/compat/kotlin/net/datamancy/platform/` unless noted.

| Decision | Current authority and remaining overlap | Boundary to preserve |
|---|---|---|
| Release membership | Schema 1 explicitly lists fragments. Schema 2 requests roots, then `GuestAuthGraph.kt:124–225` expands parents, requirements, issuer infrastructure and providers. Full SSO additionally requires equality with the entire auth catalog. Today both sets have 36 refs. `qualification/full_stack/catalog.py` converts the full release into a profile. | Release owns approved cohort; registration only makes an app available. Validate exact cohort, distinguish roots from closure, and test adding an unselected registration. |
| Application dependencies | `CanonicalGuestCompiler.kt:109–125` chains auth, application, database, peer, mail and ingress transformations before closure. `image/build-debian13.sh:198–255` still adds systemd requirements, e.g. RTC and Kopia. | Resolve imports, process startup, order-only scheduling and image helper requirements separately. Check the installed result, not only raw fragments. |
| Authentication and exposure | `guest-auth-catalog.json` declares entries; `GuestAuthGraph` grants labels and applies mode/profile exceptions. `GuestIngressWiring`, `GuestIngressInputs`, `GuestIdentitySiteInputs` implement routes and clients. `image/domain/policy.py` separately restricts public hosts. | App requests a capability; policy authorizes it; providers produce routes and clients. Keep default denial and independent public exposure limits. |
| Network attachments | `CanonicalGuestCompiler.kt:693–760` joins provider processes and networks, with Caddy and DB exceptions. `image/domain/project.py:187–192` writes another network and Caddy binding after compilation. | Account for approved domain additions in final membership. Verify exact peers, not just network names. |
| Database requirements | `GuestAuthGraph` consults `GuestPostgres.required` before projection; `GuestDatabaseInputs` also handles existing grants. `image/build-debian13.sh:15` runs `image/check-databases.py`. | App requests a database; provider owns provisioning. Keep the independent client, TLS, bootstrap and credential-reader checks as build gates. |
| Credential generation | `image/guest/site-commission.sh` accepts nonsecret policy. `prepare-site.sh:61` and `site-render.sh:408` generate material locally; PKI and VAPID have separate guest helpers. `image/build-profile.sh:24–30` invokes `qualification/full_stack/pack.py` to compose actual profile inputs. | Profile composition is build code despite its location. Separate it from verdicts. Compiler owns slot requests, guest owns entropy and custody; retain enrollment, consent and non-replay checks. |
| Persistent state | `CanonicalGuestCompiler.kt:241–245,606–608` applies image-specific ownership and includes task volumes. `prepare-site.sh` consumes `volumes.tsv`; `site-identity.sh:36–44` rejects missing returning-site storage. | Final volume contract describes desired state. The site disk is evidence of existing state. Never recreate missing returning-site data from declarations. |
| Runtime status | The image builder adds drop-ins outside the bundle. | Check expected membership separately: observing every bundled unit cannot reveal a unit missing from the bundle. |
| Functional correctness | Journey contracts, drivers, witnesses and Workplace checks are separate from inventory. | Keep expected actions, denials, roles, effects and witnesses independent. Require actual run evidence tied to the subject; neither health nor coverage is a pass. |

## Recommended first change

Label raw provider attribution explicitly and add a regression for the Caddy/OpenSearch and Grafana/PostgreSQL differences. Then export effective product/process ownership and typed edges after projection, including image and domain additions. Compare that output against the existing independent expectations **before** changing any consumers. Keep negative controls: remove a required unit, add an unauthorized network peer, or widen a credential reader; the verifier should reject each even when generated inventories agree with the faulty output. Do not generate the expected answers from the new export.

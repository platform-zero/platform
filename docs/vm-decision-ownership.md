# Who decides what runs in the Debian VM?

Use the nearest **resolved** record for the question. A release request, a compiler plan, installed files, a running site and a witnessed user action answer different questions. None can certify the next stage by itself.

## Ownership

Compiler classes below are in [the VM compiler](../compiler/src/main/kotlin/net/datamancy/platform/).

| Decision | Owner | Independent check or limit |
|---|---|---|
| Release membership | `release/*.json` or the scoped request. [Full SSO](../image/profiles/full_selection.py) takes its pins from the reviewed full release. `GuestAuthGraph` validates that exact cohort before expanding journeys. | Registration alone must not select an app. The extension test adds a scoped app without changing the full release. A parent may ship a worker without a second deployment. |
| Application dependencies | `GuestPlanning` applies revision-bound `GuestApplications` and provider wiring. `GuestUnitPlan` resolves post-OCI process requirements. [Image layout](../image/guest_layout.py) owns helper additions. | A provider import, a process requirement, an order-only edge and a journey prerequisite are not interchangeable. |
| Authentication and exposure | The [capability catalog](../graph/resources/fragments/guest-auth-catalog.json) declares supported entries. `GuestAuthGraph` applies profile policy; issuer and ingress writers bind clients and routes. | [Domain policy](../image/domain/policy.py) independently limits public exposure. A private route is not permission to publish it. |
| Network attachments | `GuestNetworks` joins declared links and resolved provider attachments. Domain projection adds the approved edge link. | Bootstrap isolation, exact database peers, domain checks and installed-unit comparison remain separate gates. Do not traverse all reverse proxy routes as app dependencies. |
| Database requirements | App bindings request access. Database providers own provisioning, grants and shared outputs. | [Database checks](../image/check-databases.py) independently enforce client policy, TLS, bootstrap isolation and credential readers. |
| Credential generation | [Profile composition](../image/profiles/pack.py) writes recipes, not site secrets. [Variants](../image/profiles/variants.py) lists permitted files and application writers. Guest preparation, render, PKI and VAPID own generation and custody. | Input bindings are checked before assembly. Guest policy, marker scope, consent, operator admission and non-replay checks remain independent. |
| Persistent storage | Final bundle `volumes.tsv` includes OCI-specific ownership and task volumes. The guest prepares P0SITE and checks original roots on return. Workplace storage is separate. | [Persistence review](persistence.md) classifies planned state, not observed durability. A missing returning-site root is not permission to initialize an empty replacement. |
| Runtime status | Time- and subject-bound guest observations, readiness probes and service results. | Neither the offline `doctor` prerequisite check nor the assembled layout observes a running service. Missing evidence stays unknown. |
| Functional correctness | Independent [journey contracts](../qualification/journey_core/README.md), drivers, negative controls and witnesses, plus Workplace tests. | [Evidence matrix](evidence-matrix.md) keeps plans, supplied results and recovery questions separate. No pass follows from availability, membership or a provider contract. |

## Inspect the stages

```sh
./check matrix --state full-sso --json > review.json
python3 -IB image/guest_layout.py "$bundle" "$extracted_immutable_root" > layout.json
```

The first command runs offline planning with cached Gradle inputs. `persistence.graph` distinguishes requested fragments, auth grants, deployed product definitions, endpoint links, process networks, install dependencies, database access, volumes and input owners **before OCI inspection**. For full SSO, 36 roots currently yield 35 definitions: JupyterHub supplies the notebook worker. Canonical schema 1 and Workplace have different closures.

The second command is read-only without `--install`. Supply the exact final bundle and its unpacked, unbooted Debian root, not a site disk. The builder itself installs and checks drop-ins before SquashFS creation. The review compares bundle inventories and units, includes the domain frontend when selected, checks helper targets and P0 drop-ins, and lists bindings from Quadlet, image overlays and P0 service files. `volumes.*.readers` records container mounts, not every possible guest accessor. This is not systemd execution, an OCI authenticity check or an audit of arbitrary Debian overrides. No report or review tool is installed as a guest service.

## Provider attribution regression

At `e5c656c` the integrated planner traversed raw YAML. A Caddy import attributed 31 of 32 journeys to OpenSearch even though schema 2 removes that link. Raw Grafana imported only Prometheus, omitting its projected PostgreSQL dependency. Traversing all resolved edges instead would pull unrelated applications back in through Caddy.

`providersNotScored.*.requiredBy` now means the prerequisites expected by the selected journey, its setup and the reviewed [integrated consumer contracts](../qualification/journey_core/providers.json). It is not a deployment or traffic trace. OpenSearch remains in the full release but has zero expected consumers among those 32 journeys. `--state full-sso` compares the independent minimum bindings against the resolved projection, including the direction of issuer ingress. Raw fragment install/restore and mount checks still run independently. Keep a direct Grafana prerequisite test without an issuer: otherwise the issuer's own database use masks a missing edge.

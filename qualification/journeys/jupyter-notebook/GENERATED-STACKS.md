# Generated assigned JupyterLab worker

The Notebook selection resolves to JupyterHub and the two workers it ships. It does not install the standalone Notebook fragment or add a worker ingress. The public entrance is the private `notebooks.p0.home.arpa` TLS route; Hub and the worker's OAuth remain separate. The scored notebook action is distinct from the Hub workspace isolation case.

## Direct

[Selection](stack-direct.json), Debian SHA-256 `66cd7b2f232bd91f0d325b89c1e11c8038d91e3b69dd92b01d80bc41d9f69154`. `HUBNATIVE1` commissioned separate personal Hub credentials for Alice, Bob and an unallocated user. No Keycloak or gateway was installed. Hub keeps its fixed allocations, private backend TLS, and normal worker OAuth.

| Fresh site (`direct.VQUuPfdl`) | Ready | Notebook | Saved stdout | Execution count | Unallocated spawn | Exit |
|---|---:|---|---|---:|---:|---:|
| 1 | 35 s | `field-6e8b15f085.ipynb` | `field-6e8b15f085: 1360` | 1 | 403 | 0 |
| 2 | 34 s | `field-e522021c92.ipynb` | `field-e522021c92: 3240` | 1 | 403 | 0 |

Alice created, ran and saved in the stock Lab UI. A fresh tab, after stopping and restarting the assigned worker, read the original source, single execution and stdout through the contents response and rendered output. No re-execution was used. The independent authenticated unallocated actor received the stock spawn refusal. The runner stopped the worker and disposed of the writable disk and browser profiles on both sites. Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/jupyter-notebook/run.py --direct IMAGE PRIVATE_SSD_SCRATCH`. Receipts under `/mnt/media/p0-qualification-scratch/hub-auth.WNAAnfYd/`. The earlier `direct.yJ36s8A2` commissioning failure does not count.

## SSO

[Selection](stack-sso.json), Debian SHA-256 `662eb022233977043f612b452d373e5865f6b970d40283eed78c42edf7a0ef13`. Hub uses its own confidential `notebooks-hub` code flow with S256, exact callback, verified issuer TLS, and PyJWT RS256 claim and nonce verification. The commissioned subject binds to the fixed Hub user before the Hub issues its session. The worker still uses Hub OAuth. There is no second password or alternate worker ingress.

| Fresh site (`auto-login.wnSNQh5G`) | Ready | Notebook | Saved stdout | Execution count | Unallocated spawn | Exit |
|---|---:|---|---|---:|---:|---:|
| 1 | 99 s | `field-3489b0dfcd.ipynb` | `field-3489b0dfcd: 3432` | 1 | 403 | 0 |
| 2 | 95 s | `field-eaea0c6954.ipynb` | `field-eaea0c6954: 4959` | 1 | 403 | 0 |

Both generated SSO sites reproduced the saved output in a fresh tab after stop/start, then stopped the worker. A separate OIDC-authenticated but unallocated person got the actual Hub spawn 403. Both guest disks and browser profiles were removed. The prior `issuer-image.jNnI2Lls` and `oidc-nav.swzbxoI7` pilots landed on the default login form and are not scored. Graph and runtime tests and bundle bindings passed. The Hub workspace and session-control journey is separate.

# Generated issuer control

[SSO selection](stack-sso.json), Debian SHA-256 `da298d1c400ab7e390b031e4bf8724c23e458cd31c6ce313cd925cccf17b03f6`. Keycloak 26.8.1 is the issuer, with private verification mail and Prometheus as a real relying entrance. Keycloak does not authenticate itself through the gateway. The compiler rejects a `direct` Keycloak journey before graph loading (`GuestAuthGraphTest.rejectInvalidPolicyBeforeLoadingAnyGraph`); this is not a direct pass or a two-mode pair.

| Fresh site (`issuer-image.s9P5KtZT`) | Ready | Same subject after enrollment and new-context password + OTP | Gateway callback | Independent ungrouped query | Exit |
|---|---:|---|---:|---:|---:|
| 1 | 89 s | `3458d3ce-b7a0-4329-9ae7-968e63e7c21d` | 302 | 403 | 0 |
| 2 | 87 s | `53ac50b5-79d6-439a-b654-cad5dcbd2f38` | 302 | 403 | 0 |

Through the shipped account console and verified TLS, each disposable actor rotated the temporary password, enrolled OTP and verified mail. The native personal-info response independently confirmed the stored mail flag and stable UUID. The warm issuer reached the previously cold gateway without another password and read the real `process_cpu_seconds_total{job="prometheus",instance="prometheus:9090"}` series. A distinct authenticated, ungrouped user was denied both the Query page and that query. Issuer and gateway logout were separate, and re-entry challenged again. Both sites and clients were removed. Bindings passed. The `issuer-control.tDnUaLzF` build without accepted archive paths is excluded.

`PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/keycloak/run.py --generated IMAGE PRIVATE_SSD_SCRATCH`

Receipts: `/mnt/media/p0-qualification-scratch/issuer-image.s9P5KtZT/`. No admin console, recovery, standalone stock mobile app or application account claim.

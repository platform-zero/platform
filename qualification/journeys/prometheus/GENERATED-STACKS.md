# Generated Prometheus Query gate

[SSO selection](stack-sso.json), Debian SHA-256 `0a60f321f4dcdcaad587a25572226f6a903498f909bac27c993999d134678739`. Keycloak and the gateway grant access to Query, not an application account. Verified HTTPS, private verification mail, password rotation and OTP on each fresh site. A first-use ungrouped identity completed issuer and gateway authentication but was refused both Query and the exact query API request. Prometheus scraped itself normally; no values or fixed target inventory were injected.

| Fresh site | Ready | Samples reproduced in a new Query page | Last raw scrape timestamp and value | Excluded page/API | Exit |
|---|---:|---:|---|---|---:|
| 1 | 69 s | 1 | `1796990616.728`, `0.14` | 403 / 403 | 0 |
| 2 | 73 s | 2 | `1796990707.787`, `0.16` | 403 / 403 | 0 |

Both sites submitted a fixed-time minute range for `process_cpu_seconds_total{job="prometheus",instance="prometheus:9090"}` in the stock Table editor. All displayed value/timestamp pairs matched the corresponding raw matrix. The new page repeated exactly those pairs. Site disks and credentials were removed; bundle input bindings passed. Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/prometheus/run.py IMAGE PRIVATE_SSD_SCRATCH`.

## Direct unsupported

`GuestAuthGraphTest.rejectInvalidPolicyBeforeLoadingAnyGraph` covers refusal before graph loading. The compiler also rejected an actual schema-2 direct selection with an empty OCI directory: `canonical guest: v3/prometheus/r3 has no direct user entry (gate)`, producing no bundle. This is a completed gate-only row, **not an auth pair**. The private scraper and dynamic discovery are unchanged.

Receipts: `/mnt/media/p0-qualification-scratch/prometheus-auth.ry0WQ7iX/`. This is separate from historical query, load, alerting and recovery evidence.

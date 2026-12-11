# Grafana: saved dashboard handoff

In Grafana 13.3.0, a non-admin Editor used **Import dashboard** to save a new table backed by `p0-prometheus`. A separately signed-in non-admin Viewer found it by title and read `prometheus:9090` in the rendered panel. The browser checked that the panel's query returned a numeric sample for the Prometheus self-scrape. Using the saved versioned dashboard resource, the Viewer tried to overwrite the title and received **403**. The Editor then reloaded and read the original title and unchanged resource version.

## Direct

[Direct selection](stack-direct.json), Debian image SHA-256 `6c3db9fb6c04941bc831a80244506ce5125393ffdc70d0bcc37e51150e19bb3a`. Grafana, Caddy, Prometheus and node-exporter only. Neither the issuer nor its gateway was installed. `GRAFANANATIVE1` and the shipped first-use helper provisioned the two personal accounts; no setup administrator was used as a member. Both signed in at Grafana over verified HTTPS.

| Receipt | Ready | Dashboard UID | Viewer overwrite | Exit |
|---|---:|---|---:|---:|
| `direct-site.QOyxrGwv` | 61 s | `scrapes-c75c83c2d38e` | 403 | 0 |
| `direct-site.gMoArEjl` | 65 s | `scrapes-e142b9e72a9c` | 403 | 0 |

## SSO

[SSO selection](stack-sso.json), Debian image SHA-256 `aee6bf9557c28f14fbd72bbe40fbfbb35f43bc2ec3aae42de9e32c48b0d2ba6c`. Grafana's own confidential `grafana-web` client used the authorization code flow with S256 and the exact `/login/generic_oauth` callback. The provider was configured to validate ID tokens with the issuer's JWKS and use the site CA. Membership of `grafana-editors` or `grafana-viewers` supplied the organization role; insecure email lookup and native password sign-in were disabled. No Grafana native roster or gateway identity header established the session.

| Receipt under `header.6IUIwcN9/` | Ready | Dashboard UID | Returning Viewer subject | Exit |
|---|---:|---|---|---:|
| `site.7pZP5aKg` | 107 s | `scrapes-ae7df7f3c3f5` | `c36384d1-38c4-4cbd-b684-adc8c88d074f` | 0 |
| `site.RG3BUK4z` | 119 s | `scrapes-a8058ecce455` | `4593fee8-48c4-4e76-90f5-7a6a6f5996cb` | 0 |

On each site the Viewer returned from the issuer account console to a fresh Grafana context without a second password. The Grafana login matched the commissioned subject, the native ID remained 2 within that database, and the same dashboard reopened. A mail-verified issuer user outside both Grafana groups completed the issuer flow but obtained no Grafana session: `/api/user` and the exact dashboard resource both returned **401**. The callback's 302 was not counted as admission. `POST /login` was denied with **403**. Issuer logout alone left the existing Viewer session usable; after Grafana sign-out the dashboard led back to an issuer challenge.

Receipts (`site.log` and `site.exit`) are under `/mnt/media/p0-qualification-scratch/grafana-auth.Dq971kDg/`. Each run used a fresh disposable site and browser profile; the writable scratch was removed. The earlier `oidc.fDjzMoE8` build is excluded: its commissioning check referenced a shell-local header outside the validator. No receipt from it or from the historical gateway-plus-password profile was used.

Reproduce each leg twice with `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/grafana/run.py --direct IMAGE PRIVATE_SSD_SCRATCH` or `--sso` and its corresponding image. This pair covers dashboard sharing and role enforcement, not [dynamic load monitoring](VM-LOAD.md), disaster recovery or release approval.

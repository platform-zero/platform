# ERPNext Desk: generated stacks

## Direct browser

[Selection](stack-direct.json): ERPNext, MariaDB, Valkey and Caddy. Neither Keycloak nor the gateway is installed. Caddy serves the Desk authority over TLS and verifies the private ERP frontend using `erp-ca.pem`; it does not publish the backend. The `ERPNATIVE1` roster commissions the ledger operator and a separate restricted Desk user without issuer accounts or mailboxes.

Image SHA-256: `dc8ca82d350943999b477a15471b22c4b4ec4a89cf977832e45b40f611d00a5c`. Each run used a fresh Debian site and separate clean Chromium contexts. The operator saved a Customer through the stock lookup dialog and reopened the document from the Customer list. The visitor signed in, saw the Desk refusal and got 403 reading that exact Customer. An uncached owner read after the denial confirmed the same ID, label, Company type and author (`labowner@p0.invalid`).

| Receipt | VM ready | Saved and reopened Customer | Visitor read | Exit |
|---|---:|---|---:|---:|
| <a id="d1"></a>D1 (`nvme1`) | 178.0 s | `Workshop client 8a0630cbf7d2` | 403 | 0 |
| <a id="d2"></a>D2 (`nvme2`) | 175.0 s | `Workshop client 46b9122b489d` | 403 | 0 |

Reproduce with `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/erpnext/run.py --direct IMAGE PRIVATE_SCRATCH`, once per blank site. Use a private disposable directory on local SSD for the writable site disk; retain the immutable image and receipts on qualification storage. Runs `d1` and `d2` with concurrent media-backed writable disks both timed out before any browser action and are excluded. The diagnostic boot is not a workflow receipt.

## SSO browser

[Selection](stack-sso.json). Image SHA-256: `7a68d922c15043301a41c9d32206bdd406005ac3a9b61534856fe615827e7541`. Group admission at the gateway and application sign-in are distinct. The SSO-only [Desk callback](../../../graph/resources/fragments/v3/erpnext/r1/desk-oidc.py) exchanges a code for the `erp-desk` client with S256. It checks the signed ID token, issuer, audience, authorized party, nonce and agreement with the gateway subject. It asks Frappe to establish its normal session only for the original enabled, non-admin Desk user bound at commissioning. It does not find users by IdP email or create an account on return.

On each site the operator signed in cold. In another clean context the operator warmed only the issuer via the account console, returned through a cold gateway and observed the Desk client request and exact callback without entering another password. Frappe returned the same local member on both logins. The operator then saved and reopened a new Customer. The independently signed-in Desk visitor saw the record refusal and got 403 on that Customer; the operator's uncached read confirmed its identity and contents afterward. Desk logout ended protected access; the disabled password endpoint returned 401. Separate issuer and gateway sign-outs restored the issuer challenge. No native Desk password was handed to either browser.

| Receipt | VM ready | Issuer subject | Saved and reopened Customer | Visitor read | Exit |
|---|---:|---|---|---:|---:|
| S1 (`cookiesite.uN6y5ZDh`) | 224.1 s | `fb909e83-38ac-4752-8bdf-569956595c02` | `Workshop client 03e69d4391c7` | 403 | 0 |
| S2 (`cookiesite2.MxmKaovR`) | 218.0 s | `56ea5fde-78a9-4ebc-a4c6-3d8d248ca9e8` | `Workshop client c6c7a83a4f99` | 403 | 0 |

Use the direct command above with `--sso` and the SSO image, once per blank site. An earlier build reached Desk but failed application sign-in and is excluded. The scored build transports the short-lived encrypted flow cookie using unpadded base64url so Frappe's cookie quoting cannot alter its padding.

**Scope:** ERPNext Desk Customer creation and record authorization in both generated modes. The earlier [gateway-plus-password workflow](README.md) is not SSO evidence. No mobile client, journal posting, recovery or full-release approval is included.

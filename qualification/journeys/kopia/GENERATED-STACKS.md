# Generated Kopia operator journeys

## Direct

[Selection](stack-direct.json), Debian SHA-256 `656bce1e46e121503b65813eed77b2130792ddbc8b9551597a679da42fc24c1d`. This stack contains the pinned Kopia 0.23.1 manual task only, no Keycloak, gateway, browser endpoint or daemon. Both fresh sites commissioned independently held native repository passwords. The shipped CLI initialized once, snapshotted the synthetic export, refused repeated init and a wrong password, and restored from the independent stopped-site copy with the source deleted. The offline reviewer read the exact 60 bytes (SHA-256 `577110b4ae4529479f034bfbd23cff48dc99a30078867516979d467f70428888`) and checked the whole repository fingerprint unchanged. Clean shutdowns, independent recovery copies, and credentials were checked or cleaned up by the driver. This is not application or full-release recovery.

| Fresh site (`kopia-auth.NcmWhqaG`) | Snapshot + repository witness | Independently checked restore receipt | Exit |
|---|---|---|---:|
| `6462af3d-3113-4c9e-ba94-f52561b20904` | `500ce72609ded822f6f97dc904bf90f0e10d8c565237680be5f4c61a8e51b66b` | `6810d20340a5315cc27e493acf788de29b37f01787d834ce065d572b6801dee3` | 0 |
| `67fac895-2b2b-4d66-b1fd-a1c84ba449a5` | `7e6e2e679dc719c37eb1d3dfe994f3d391e0b3153077e96b732a9ab526e99c34` | `976ca699a9b3aea42f67d99ab152d85264b583511f140cd7cb71bd033cd9305f` | 0 |

Use the [manual driver](README.md#reproduce) with the generated image and hash. Receipts and dedicated images under `/mnt/media/p0-qualification-scratch/kopia-auth.NcmWhqaG/`.

## SSO

[Selection](stack-sso.json), Debian SHA-256 `03de9c90568c108ae75039a899d331db0000b4a406c64669eec25888262c5926`. A Keycloak operator can request exactly `kopia-task verify` via the fixed TLS console. This is scoped operator authorization, not a Kopia user account. The host custodian separately initializes the repository and arms the operation with a root-only, single-link `0400` `/run/p0-kopia-custody/password` containing its 64-hex repository password and newline in a root-owned `0700` directory. The password is not sent to the browser or Caddy and is not installed by the build. Caddy sees only the authenticated Unix socket, not a Podman socket or repository mount. The native CLI runs offline with a read-only repository. Init, upload, restore, repository download and arbitrary commands are not web operations.

| Fresh site (`mail-fixed.LpXpyOd8`) | Ready | SSO verification ID | Independent unchanged snapshot + repository digest | Excluded read/verify | Exit |
|---|---:|---|---|---|---:|
| 1 | 81 s | `352fcf57dfe5e5a98b46cd998d48a12d` | `97f51b99c88271db0c6356f38a9603696ea271ec516de5e00474a1d9dddd223b` | 403/403 | 0 |
| 2 | 81 s | `125894b685f0272400cd3c9f9337881d` | `8fa34e529c078d601f4e9518f0abf2622a1ace05354697d10b116de714cc6e64` | 403/403 | 0 |

The root custodian staged a disposable snapshot and deleted its source before scoring. A separately enrolled operator requested full native verification. A new browser context entered through the issuer console, then reused its issuer session at the cold S256 gateway, and read the exact `verified` receipt without another password. The observer independently listed the same snapshot root through Kopia, checked the unchanged repository fingerprint and matched the broker's root-only receipt ID. An authenticated nonoperator was refused read and execution and left the receipt unchanged. Issuer logout left the gated session usable; separate gateway logout forced a new challenge. Both VMs and temporary credentials were removed. Scoped graph, Go, commissioning and binding checks passed. The `verify-image.hGfx5bt4` and `mail-diag.OgvtXm37` mail-bootstrap failures are excluded (the runner's roster was not yet allowed by the image).

Run `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/kopia/sso.py IMAGE PRIVATE_SSD_SCRATCH`. SSO verifies; it does not restore. The two mode-specific operator actions are not interchangeable.

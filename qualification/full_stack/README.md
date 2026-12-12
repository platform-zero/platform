# Shared-site SSO qualification

This runner executes the catalog's 32 supported Web, Web importer, and stock Android cases serially on one private Debian site without resetting the site. It repeats the sequence on a second fresh site from the same SHA-256-pinned image. The smaller disposable product stacks remain the fast baseline.

Build and commission for exactly one authentication mode. The shared-site runner requires SSO and an image with the matching fixed commissioning profile. Use the private LAN wrapper for WebRTC and stock Android, an operator-owned mode-0700 scratch directory, the reviewed APKs, and an explicit verified image hash. See `run.py --help` and [boot supervision](BOOT-SUPERVISION.md) for the runner interface and fixed startup deadlines. Never use a production site.

The runner owns lifecycle and handoff custody. Journeys own stock client actions, independent readback and denials. A site is not qualified by a successful compile, render, boot, handoff, or callback. A pass requires 32 observed rows on **each** of two distinct guest-issued UUIDs with clean shutdown, on one pin. Do not pool sites, pins, or scoped results. Neither the full-stack runner nor its receipts change the canonical Debian baseline.

## Recorded boundary

| Image | Site | Auth | Observed | Blocked | Failed | Lifecycle |
|---|---|---|---:|---:|---:|---|
| FULLSSO9 | `f68f1018-5bb3-426d-ac9e-15ec36d06edb` | SSO | 20 | 5 | 7 | clean |
| FULLSSO9 | `c6cf7567-5e0d-4f7b-a067-a3ee27ad93e8` | SSO | 20 | 5 | 7 | clean |

FULLSSO9 image SHA-256: `0073279fb3a80e5e2dca9b8d237df5d570f84db624203d8ee376bdef69e32e99`. Both sites had identical outcomes. Blocked: DoneTick Web, Jellyfin Web and Android (site-owner), JupyterHub Web (shared first use), and qBittorrent Web (private transport). Failed: ERPNext Web and both Home Assistant clients before handoff; Planka Web and LiveKit Android at client exit; Seafile Web at native share grant and SOGo Web at independent readback. Element Android, Mastodon Android and SeaDroid were observed on both sites.

The corrected successor built and rendered with image SHA-256 `d4a4e5dd568115d25c1d35561b22193f0e11858b2fd700f5da6ec69c55f803f8`. Site `07e58b8a-ea6d-42b2-ad11-80309be20b1e` observed DoneTick Web, ERPNext Web, Jupyter Notebook Web and JupyterHub Web. These are first-site observations, not a paired result. Both Home Assistant handoffs still failed. Planka Web stopped at `setup-actor` and Seafile Web at `grant-readback`. No full-stack image is qualified or promoted by these receipts.

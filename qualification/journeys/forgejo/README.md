# Forgejo private issue

For the two-site generated direct and native OIDC results, see [generated stack receipts](GENERATED-STACKS.md). The selection below is the historical profile.

Run `python3 -B qualification/journeys/forgejo/run.py IMAGE SCRATCH` with a VM built from `release/p0-qual-forgejo.json`. The fresh site's `--forgejo-roster` enrolls three ordinary native accounts, without mail or initial repository rights. The driver uses each original handoff once, changes each initial password in its own browser context and verifies the signed-in username.

The owner creates a private repository, adds the collaborator and opens issue #1. The collaborator finds the issue in its list and posts a run-specific comment. The owner reloads and sees both the exact rendered comment and its author's profile in that comment. The third signed-in user follows the real repository and issue URLs: both must be refused without showing the private content. No administrator, API token, public Git host, Android substitute or CI job is used.

Two consecutive fresh sites passed, exiting 0. VM readiness was 103 and 99 seconds. `fjcollab` authored `Reviewed the handover cb92dc85fe94.` and `Reviewed the handover 517af8a207ab.` on the respective sites; `fjvisitor` received HTTP 404 on both private URLs on each. QCOW2 SHA-256: `b8d80e58618bcf5447c06e628eb3255a37b64a19929a807abdee19d77de23203`. Earlier attempts stopped while verifying the posted comment; the check now reads its rendered content, not the hidden raw editor copy. This evidence covers the browser issue workflow, not Git transport, runners, recovery or release approval.

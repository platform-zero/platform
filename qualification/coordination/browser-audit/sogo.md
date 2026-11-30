# SOGo — blocked before appliance INSTALL

**Grade: selected source + offline adapter controls only.** No browser, product, mail delivery, site or phase receipt. `release/p0-canonical-full.json` selects `v3/sogo/r2` and `v3/mailserver/r1`. `cases/manifest.json` has one SOGo WEB/BROWSER row (`cases`, not `applianceCases`). Its `.datamancy.net` URL is not the appliance destination.

**Shipped interface.** `GuestIngressInputs.forSelection` rebases the r10 `sogo` APP route to `https://groupware.p0.home.arpa/` → `/SOGo/` → TLS Apache `groupware:8443` on `sogo-web` → `sogod:20000`. Native SOGo 5.12.12-1 (`release/downloaded-candidate-inventory.json`, amd64 manifest `e707534377ba45814d9cb4208bd008184327e319605607c738318711c00c5b5a`). `SogoRuntime.siteInputs/configuration`: native SQL password/session, Calendar landing, no trusted proxy authentication or SOGo superusers. Neither Keycloak login nor the private readiness URL is a groupware login. This is not official Android-client evidence.

**Missing fixture/identity; product decision.** `GuestFederationSiteInputs.forSelection` calls `SogoRuntime.siteInputs`, **not** `canonicalInputs`: setup creates the PostgreSQL `sogo.users` directory with SELECT for the daemon but inserts no people. Base Stalwart seed has no accounts. `GuestOwnerMail.templates` / `MailRuntime.ownerDeliverySeed` can provide a verification sender and an owner IMAP *reader* (examine/search/fetch, not append); optional team mail readers aren't SOGo SQL principals either. SOGo forces external login by email; needs matching mailbox credential, mail CA, IMAPS `mail:2993`, working Drafts storage, Postgres, Memcached and persistent `/home/sogo/spool`. SMTPS `mail:2465` is configured but delivery is not needed. No borrowing verification mail, recovery admin, sender or unrelated roster. Product/identity owners must decide how a fresh site supports an ordinary groupware owner with draft persistence and a separately authenticated, unshared outsider, or explicitly record this workflow as unsupported. No grant/seed change here.

**Existing adapter and fixes (`suite defect`).** `qualified-runner.py` → `sogo-browser.py` → `sogo_qualified.observe` → pinned `SogoBrowserProbe.java:canonical` (Java Playwright/Chromium). C1 is r9/QClient/served-leaf bound, not an appliance driver. `QualificationMailSogoCaseInputs` stages a random 4096-byte attachment; native INSTALL alone journals Alice's private CalDAV event/CardDAV contact and keyboard-created unsent draft. Bob and outsider are native negative actors. WEB calls readback mode even on INSTALL, dependent on the completed native producer; never run the historical send diagnostic for this case.

- Check the saved **mailbox** UID from Alice's Drafts permalink, not a substring match on the compose response ID. Bind the exact message button, typed body and downloaded attachment bytes; don't report fresh keyboard composition on readback. Separate speed-dial expansion from the one permitted compose POST; refuse the send endpoint. Source pins updated only in SOGo adapters.
- Require distinct fixture credentials; owner-positive resource reads before accepting signed-in outsider 403/404 for the same draft and event. Mail resource check is supplemental, **not** a rendered mailbox refusal. The denial screenshot now requires navigation to the actual event refusal, not a screenshot of the outsider's unrelated landing page after JS `fetch`.
- WEB checks original INSTALL member and RESTORE isolation target generation, stopped-source binding and different target member CID. These are C1 checks, not a cold-disk witness.

**Required appliance witness (`needs live evidence`, future authorized suite owner).** Journal once on fresh INSTALL, then in a fresh owner session see original event/contact and exact saved draft, body and attachment hash; in a different authenticated session deny those same private resources (anonymous redirect isn't sufficient). No-policy reboot: same actors, ACLs, DAV paths/ETags/hashes and Drafts UID/content; no reseed, compose or send. Independent cold restore: bind original install oracle and site/disk custody, stopped leased source, distinct restored disk with Postgres + `sogo-home` + `mail-store`, prior `sogo-db-init` and `mail-init` completions skipped. Repeat UI readback/denial without bootstrap. Actual save/UID URL, attachment download, DAV cookie/visible error presentation and mailbox rights remain unverified on the selected UI. Historical component SMTP/IMAP results don't witness these phases.

**Shared harness (proposed only).** Keep admission closed. After an approved actor/fixture contract, coordinator would need a SOGo-only branch in `Coverage.applianceBrowser` and `qualified-runner.py:appliance_browser` with the existing selector, dedicated guest closure/entry point, exact groupware site origin and phase-specific oracle in the stopped-source lifecycle. Do not retarget the legacy Java QClient or relax any other case's checks. Isolated dispatch control (source parse only, no invocation), from repo root:

```sh
python3 -B - <<'PY'
import ast
from pathlib import Path
p = Path('qualification/scripts/qualified-runner.py')
f = next(n for n in ast.parse(p.read_bytes()).body if getattr(n,'name',None)=='appliance_browser')
choices = next(n.value for n in f.body if isinstance(n,ast.Assign) and getattr(n.targets[0],'id',None)=='selected')
assert 'sogo--workflow--web--browser' in ast.literal_eval(choices), 'no SOGo appliance dispatch'
PY
```

Expected/observed exit **1**, `AssertionError: no SOGo appliance dispatch`. Offline regression: `python3 -B -m unittest discover -v -s qualification/tests -p 'test_sogo_qualified.py'` — **5 passed** (mock child, original vs replacement/foreign URL, wrong target, missing/changed bytes and intent guards). No Java/browser execution or qualification pass inferred.

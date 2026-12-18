# SearXNG upstream search — opt-in, disposable SSO only

This is **not** another scored client. `run.py`, `stack-sso.json`, `journey.json`,
the 32-case roster, offline corpus, exact fixture expectations and galleries are
unchanged. Do not point this diagnostic at an operator site or a full image.
It sends `Debian documentation` to third parties and optionally sends the
additional public queries below. Only run with explicit permission for those queries. No crawling, ingestion, DB provisioning
by the client or navigation to result links.

## Separate build and invocation

Use the [Debian builder](../../../image/README.md), a Python-capable Debian 13
base (`--ntfy-capable` at base creation), the reviewed SearXNG/SSO OCI set,
and the [offline journey prerequisites](README.md), plus Python 3.11+ with Pillow.
Use an unprivileged account, a clean environment without debug, trace, proxy
or key-log overrides, an unused build path and a new output name under an
owner-only 0700 directory. VM scratch must be private 0700 under `/mnt/stack`
(clear inherited setgid and default ACLs). Leave at least 178 GiB disk and
40 GiB host MemAvailable; schedule apart from other VM work.

```sh
umask 077
suite=qualification/journeys/searxng
image/build-profile.sh image "$suite/stack-real-sso.json" "$OCI_DIR" "$NEW_BUILD" "$DEBIAN_BASE_TAR" 1780000000
PATH="/usr/sbin:$PATH" python3 -B "$suite/run-real.py" "$NEW_BUILD/p0-debian13.qcow2" "$VM_SCRATCH" "$NEW_PRIVATE_OUTPUT"
```

The selection is accepted only for the single generated r1 SSO gate with
`SEARCH1`. No full-stack or direct override. The r1 install job checks an unused
volume instead of creating documents. Its settings preserve the generated
secret slot and host but replace SQLite with the broad stack search profile.
Only HTML and JSON; no autocomplete. A missing connector means **no upstream
results**, never a fallback to synthetic data.

## Stack search catalog and demonstration

[The shared catalog](../../../compiler/src/main/resources/runtime/searxng-engines.json)
selects **96 SearXNG adapters in 14 tabs**, not 96 independent providers or
96 proven working services. A normal query goes to the eight General engines,
not to every specialty site. Each adapter has one primary tab (at most 12 per
tab); use the native category bar, engine shortcuts or preferences to narrow a
search. Disclose only public terms: upstream providers see the query and the
connector's IP. Review their terms, capacity and rate limits before deployment.

| Tab | Configured | Examples | Optional demonstration term |
| --- | ---: | --- | --- |
| General | 8 | Bing, Brave, DuckDuckGo HTML, Google, Mwmbl, Qwant, Wiby, Yep | Debian documentation (always) |
| Images | 8 | Wikimedia Commons, Openverse, Art Institute of Chicago | Eiffel Tower |
| Videos | 10 | PeerTube, Sepia Search, CCC Media, YouTube | Debian |
| News | 8 | Reuters, Tagesschau, Bing, Google, Brave | Berlin |
| Map | 1 | Photon / OpenStreetMap places | Berlin |
| Music | 5 | Bandcamp, Deezer, Mixcloud, podcasts, Commons audio | Beethoven |
| IT | 10 | MDN, Microsoft Learn, Stack Overflow, Linux wikis | Array |
| Science | 8 | arXiv, Crossref, OpenAlex, PubMed, Google Scholar | solar energy |
| Repos | 6 | GitHub, GitLab, Codeberg, SourceHut, Hugging Face | Debian |
| Packages | 12 | crates.io, PyPI, npm, Go, Docker Hub, F-Droid | markdown |
| Books | 7 | Open Library, Goodreads, Wikisource, Wikibooks | Pride and Prejudice |
| Dictionaries | 3 | Wiktionary, Jisho, Etymonline | river |
| Files | 4 | Commons files, OpenAIRE and Hugging Face datasets | climate |
| Social media | 6 | Hacker News, Lobsters, Lemmy, Mastodon hashtags | debian |

Append `--showcase repos packages science map` to the invocation to exercise
those four tabs, or `--showcase` alone for all 13 specialties. Quote `'social media'`.
The default checks all configured engines and tab controls but sends only the
General searches. Each extra probe uses one authenticated POST to a fixed
subset of up to three adapters and requires a relevant witnessed HTTPS hit
on an expected result domain. Map results also need Berlin coordinates;
images need an actual image result with Wikimedia media metadata. No arbitrary
term, URL, downloads or click-throughs. The review remains the General HTML page.

The catalog uses adapters in the reviewed SearXNG `2026.12.11-810901eb5`
archive. It excludes inactive, credential-dependent, arbitrary-instance and
contact-required engines (e.g. the Wikipedia summary and Nominatim adapters),
local indexes, torrents and AI inference. No invented operator contact details.
English is the default. Language-dependent wiki endpoints are limited to the
listed English hosts. For a refresh, review adapter names, request hosts and
setup requirements together; the compiler binds the catalog digest into the
settings and the assembler checks it before installation. Keep matching host
and guest versions. Engine outages, throttling or challenges remain possible.

## Boundary and evidence

Both Podman networks remain internal. QEMU stays `restrict=on`. A service
opens only `net.p0.search`, enters the running SearXNG network namespace,
drops privilege and binds a loopback CONNECT endpoint there. The dedicated
socketpair peer in `image/search_link.py` routes by TLS SNI and resolves only
exact catalog names through the host resolver. It checks public unicast IPv4
and dials that numeric address on
443. No host listener, generic DNS forwarding, local-network destinations,
certificate substitution, guest default route or firewall changes. Ordinary
certificate/hostname verification stays in the pinned SearXNG client. The
link carries bounded TLS streams, not a URL/path policy; the journey itself
controls the public term. The native signed image proxy and browser CSP keep
external previews off the client network. Only listed hosts can be reached;
other thumbnails may be unavailable. Preview-only hosts cannot count as search
evidence. Multiple adapters may share a search authority: the witness measures
traffic to that authority, not decrypted URLs. The separate operator projection requires its own
reviewed image and dedicated port attachment. This diagnostic is not operator
commissioning, release admission, recovery or authorization to publish.

The two fresh contexts use the same Keycloak password, MFA, verification-mail
and callback flow as the offline driver. The reader checks `/config`, submits
the visible POST form and independently requests JSON with same-origin cookies.
Each request must produce at least two distinct relevant HTTPS documentation
paths on Debian domains with snippets and reviewed engine attribution. For
each credited source, require fresh server bytes after a TLS handshake flight
*during that request*, measured by the host peer, not inferred from page text.
No fixed rank or reliance on the engine's estimated count. A partial engine
outage is not credited to the failed engine. Fixture, empty, CAPTCHA-only,
redirect/login, error and unwitnessed responses fail. CSV must be refused.
The ungrouped actor must complete SSO and get 403 at both entry and query.

Only after those checks, the reader's visible results page is rechecked and
captured by `journey_core/review.cjs`. `review.collect` admits the private PNG
from tmpfs; the runner checks mode, SHA-256, dimensions, PNG integrity and
pixel decoding. Success reports counts, contributing engine names and the
exact `screenshots/01-searxng-real-web.png` path (1920×1080, 0600) and hash
after teardown. No login/error screenshots, traces, transcripts, account
handoffs or galleries are exported. No run or upstream success is implied by
these instructions.

# Platform Zero v3 — independent acceptance

Owned by the integration agent, **not** by the implementation agents. The only executable code today checks structural coverage; `cases/manifest.json` is empty, so it correctly **fails** against all 89 inventory IDs. There are no Playwright, Android, restore or real-domain functional tests yet. Never treat structural completeness as a functional pass.

Use Java 21 and `./gradlew test` for checker unit tests. `./gradlew installChromium` (with `PLAYWRIGHT_BROWSERS_PATH=/mnt/media/p0-v3/cache/ms-playwright`) prepares an independent browser; `./gradlew realWeb` runs a **diagnostic-only** real-domain ingress test. It currently fails on Cloudflare HTTP 521 because no v3 origin is installed. This diagnostic does not count for any of the 89 service journeys. To see the deliberately failing gate:

`./gradlew run --args='/home/gerald/p0_v3/platform/src/main/resources/services.json /home/gerald/p0_v3/acceptance/cases/manifest.json'`

Each selected ID must be classified as WEB, ANDROID and/or HEADLESS and have an actual executable runner per declared surface. For all services with web UIs, real Playwright journeys are mandatory. For all services with Android apps, real emulator journeys using official apps and real domain/API auth are mandatory. Jobs need real effect checks. All journeys must also verify restored state, and run during **both** back-to-back v3-only clean reinstalls on this host. The original Worklane remains untouched. Keykeeper only has a web UI and CLI in v3; its Android app and extension are out of scope.

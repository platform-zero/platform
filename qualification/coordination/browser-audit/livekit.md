# LiveKit WEB — blocked; source + offline harness controls only

**Fixed (`suite defect`):** `qualification/runners/livekit-browser.py` no longer turns the native SDK probe into `browser-workflow` and `browser-authorization-denial`. The WEB entry refuses before reading the request, loading the helper or writing a result. No change to native, shared harness, release, grants or admission. No appliance phase or client compatibility was verified.

### Selected widget and media boundary checked offline

The eleven-fragment Element chat plus LiveKit selection compiled (25 services, twelve initializers). Full OCI verification of the selected Element Web artifact confirms the local `app/widgets/element-call/index.html` and `config.json` are present. The active guest SFU recipe keeps TURN disabled and Caddy on the private HTTPS path. The existing no-NIC qualification relay transports HTTPS, not ICE media. The next unblock is an admitted original Element room lifecycle plus a destination-bound private media harness for two browser contexts using synthetic camera/mic. No SDK, public route or human substitutes; no VM or call ran.

### Where a person would make the call

`release/p0-canonical-full.json` selects LiveKit r1, Element r2, Synapse r1, MAS r3, Keycloak r3 and Caddy r3. Image references in `release/{candidate-images,helper-candidates}.json`: livekit-server **1.13.11**, lk-jwt-service **0.9.0**, Element Web **1.12.33**. The `cases` WEB row selects `https://matrix-rtc.datamancy.net/`; there is no LiveKit `applianceCases` row. That URL is neither a guest destination nor a call UI.

* `graph/resources/fragments/v3/livekit/r1/fragment.yaml` runs the SFU, authorizer and `rtc-web` (the Element **image used as nginx**). `GuestStaticFederation.inputs` selects `LiveKitRuntime.canonicalNginxConfig`: `/` returns 404, `/healthz` readiness, `/fixture` just a title, `/livekit/jwt/...` the authorizer and `/livekit/sfu/` the signaling proxy. No room dashboard or Meet client there.
* The human entry is **`https://chat.p0.home.arpa/`** → Element Web (`/app`, site `/config.json`) → MAS / Keycloak sign-in → private Matrix room → Element's call controls. `GuestIngressInputs.forSelection` rebases the r10 chat/RTC routes; `GuestFederationSiteInputs.forSelection`, `MatrixRuntime.elementConfig` and `MatrixRtcRuntime.rtcTransport` agree on `matrix.p0.home.arpa` and RTC focus `https://matrix-rtc.p0.home.arpa/livekit/jwt`. The guest authorizer advertises `wss://matrix-rtc.p0.home.arpa/livekit/sfu`. Synapse membership, including the scoped `rooms:is_joined` registration, matters; a Keycloak login or service key is not room access. The config enables group calls/video rooms; it does **not** demonstrate the bundled call widget loads or two users can join. No separate Element Call deployment is selected. Element X in `cases/official-clients.json` is a separate mobile claim.

### What the old entry actually checked

At baseline `livekit-browser.py` pinned `livekit-native.py` (`fe59dc35…`) and called `execute(..., forced_variant='BROWSER')`. That's a C1 `QCLIENT_RUNNER` contract: prepared room proof, original `@owner`/`@reader` on `matrix.datamancy.net`, case-local bearers and media key. Python calls `whoami` and `/livekit/jwt/sfu/get`, checks signed grants against sealed SFU inputs, and hands tokens to Java. `LiveKitBrowserProbe.page/join/main` visits **`/fixture`**, injects the separate livekit-client **2.15.6** SDK/worker and publishes canvas video + oscillator audio. Its decoded colors/tone, wrong-key failure followed by successful decrypt, relay ICE stats, DTLS and reliable data are meaningful **transport** checks if run. Neither corrupt-signature rejection nor unreadable frames with a wrong key is a signed-in nonmember refused by the shipped UI. No Element sign-in, room selection, call button, camera/microphone consent, or human hang-up is exercised. The output even specifies `fullStackAcceptance=false`.

### Outstanding and who can resolve it

| Gap | Resolution needed before qualification |
|---|---|
| `missing fixture/identity` | Site/identity owner: demonstrate two distinct original upstream subjects linked to MAS/MXIDs and entitled to the same encrypted room, plus a verified nonmember of the tested room (can test a second restricted room). Guest MAS disables passwords and renders `allowed_usernames.literals: []`; the static Element client/`matrix-mas` OIDC client are not participant grants. No bound guest room roster, recovered device/key fixture or UI-first media source found. Do not import C1 bearers or register replacement users. |
| `product decision` | RTC owner: state the supported in-image call client and authorized room lifecycle/media path. Guest `livekit.yaml` uses `auto_create: false` and `turn.enabled: false`; the enabled TURN **template is not mounted as the active config**. A machine-prepared transient SFU room or an HTTPS relay is not original Matrix membership or proof of forced TURN. Do not enable TURN, publish ports, or give a browser RoomService privileges to fit the probe. |
| `shared harness` (proposal only) | `qualification/runners/guest_multi_origin.cjs:fresh` closes **every** WebSocket, limits subframes/Authorization to issuer exceptions and provides no capture grants. Keep those defaults for SearXNG, Wiki.js and Seafile. If approved, add a separate LiveKit-scoped context/driver: permit only observed selected widget frames, exact Matrix/RTC auth hops and site-pinned SFU signaling; origin-bound mic/camera permission with deterministic fake devices for participating contexts only. Test permission-denied behavior separately. Transport owner must supply an isolated, destination-bound ICE/media path, not general network access; a WebSocket exception alone cannot carry the WebRTC media. |
| `needs live evidence` | Future authorized UI owner: verify the selected local client/permissions, then execute the three observations below. No live action authorized here. |

**Required witness:** On INSTALL, bind original subjects, MXIDs, membership, room/event and client key recovery commitments; have both members sign in separately, start/join in Element, see the other participant, receive identifiable media and leave. Confirm the signed-in nonmember can use their own account but cannot join/receive in the restricted room; distinguish anonymous sign-in, device refusal and wrong-key failure. On **no-policy reboot**, use the same identities/room and original keys without enrollment or reseeding; establish a *new* call. On **independent RESTORE**, hold the cold source stopped/leased, verify original room/event, memberships, key custody and exclusions on the restored site before repeating the call and denial, no policy/bootstrap replay. Live participants, SFU rooms, JWTs and active calls are ephemeral, not recovery oracles. Do not waive the separate encrypted-media, wrong-key or TURN requirements.

**Offline controls** (repo root):

```
python3 -IB qualification/runners/test_livekit_browser_boundary.py       # 3 OK; entry refusal, no delegation, -O guard
python3 -IB qualification/runners/test_livekit_owner_control.py         # 5 OK; synthetic custody/pin controls
python3 -IB qualification/runners/test_social_matrix_source_closure.py  # 3 OK; transitive pins/topology source
node qualification/runners/check_livekit_signaling.cjs                 # exit 0: both mocked sockets closed
node qualification/runners/check_livekit_signaling.cjs --require-rtc   # expected exit 1: selected signaling closed, not connected
```

The entry refusal control was red on the old wrapper (generic native failure). The signaling control captures `fresh`'s actual handler with a test double before page creation; it neither starts Chromium nor opens a socket. These results are about the harness, not the product.

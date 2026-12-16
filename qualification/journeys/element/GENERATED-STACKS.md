# Element: generated authentication stacks

The only selected journey root is `v3/element/r2`. These results concern new messages exchanged in a private encrypted Matrix room on isolated disposable Debian sites. They are not evidence for LiveKit, push notifications, federation, old-message recovery or release approval.

| Stack | Selection | QCOW2 SHA-256 | Member authentication |
|---|---|---|---|
| Direct | [stack-direct.json](stack-direct.json) | `c4a6feb1c76ece404efce12f13a8e26a5236e8f5e0e9b670327fbca81bffc186` | Element → MAS native member password. MAS, Synapse, Element, Postgres and Caddy only; no Keycloak, gateway or upstream OAuth provider. Password self-registration is disabled. On a fresh test site the observer uses the shipped `mas-cli manage register-user --no-admin` for three distinct accounts and checks they are non-admin. |
| SSO | [stack-sso.json](stack-sso.json) | `364348995a55b7f8e8825a89f6a652bd89206b08efe7e373b2c4bf530edd0c02` | Element → MAS → Keycloak `matrix-mas` client with S256, exact callback and subject-bound account. No native MAS passwords. The disposable returning member has only self-profile read at the account console; the observer checks the non-admin MAS link against the commissioned UUID. |

Build using `image/build-profile.sh image` with the specified JSON, the pinned OCI inputs, Debian base and epoch `1764201600`. Both bundles passed `image/tests/check-input-bindings.py`. The direct stack retains Synapse’s delegation and private MAS-to-Synapse network. It does not expose the admin API or replace user sign-in with a provisioning credential.

From the repository root with the host prerequisites in [README.md](README.md):

```sh
umask 077
export PATH="/usr/sbin:$PATH"
# Repeat each command on new blank sites. Each invocation creates a separate site
# for the stock phone; --phone-only --apk runs just that leg when needed.
python3 -B qualification/journeys/element/run.py --sso "$sso_image" "$private_scratch" --apk "$apk"
python3 -B qualification/journeys/element/run.py --direct "$direct_image" "$private_scratch" --apk "$apk"
```

**Devices and denial.** For a returning encrypted client, the original member obtains a new recovery key through Element Web's settings. The new device signs in normally and uses Element’s own verification form when prompted. The test neither resets the digital identity nor copies sessions. The key is never printed; the phone fixture's temporary handoff is in private tmpfs. Browser tests match encrypted acknowledgements to decrypted text at the same event ID in both directions. In the phone test only the app sends Bob’s reply; Alice must decrypt it and see the matching encrypted event from Bob. A third admitted member follows the same room link in Web and must get `403 M_FORBIDDEN` on join without seeing either message. This is room authorization, not a login denial or a phone-side 403.

Historical stock Element X measurements: publisher release `io.element.android.x` 26.10.0 (202610004), Google APIs API 34 x86_64, fresh AVD each time. APK SHA-256 `c974bf384c98926765746b1324cd43f75c54bc3ba542957132c887698eacf9a6`; signer SHA-256 `6a2fdc3148049ce0d5c6e85010723b83fb207d20c7477f5c22ac53c877e92d47`. Element X trusts the site CA through Android’s certificate settings and uses its real Custom Tab. No TLS exceptions. This differs from DoneTick's stock trust requirements.

## Direct browser

| Run | VM ready | Encrypted event read back by Alice | Nonmember join | Exit |
|---|---:|---|---:|---:|
| D1 | 30.0 s | `$iKO3XPVkeScdlTf4LXMel1MlIMOXgw0ffAxifNNNiKY` | 403 | 0 |
| D2 | 27.0 s | `$VlzN0pGvcsK220gEGh4EHRP7zRrN6dVmGI3wMt0tE4s` | 403 | 0 |

## SSO browser

Each cold login and warm return observed an actual `matrix-mas` S256 request and the MAS callback. For the return, a separate account-console login warmed only Keycloak in a clean browser context. Before Element entry there was no MAS or destination cookie. Synapse `whoami` returned `@chatalice:matrix.p0.home.arpa` on both logins. The guest independently matched her non-admin MAS link to the commissioned issuer subject. After the exchange, the driver signed out of Keycloak, ended the MAS browser session, removed the Element device using the UI and required a new issuer login. No gateway login was substituted for MAS.

| Run | VM ready | Issuer subject | Encrypted reply read back by Alice | Nonmember join | Exit |
|---|---:|---|---|---:|---:|
| S1 | 81.0 s | `12964e83-28ce-435e-a324-8795ef7b0a4a` | `$yWdL26NGKSdQadNY3J0bNdbMdTLqAyStglWrLnlJ7Xc` | 403 | 0 |
| S2 | 94.0 s | `65d99dfa-5a3c-469d-aa52-71b41b404232` | `$wnHFjTDGW5HAl30S96-Q5gCYTv1Ojx3bpoD5gNjjTmo` | 403 | 0 |

## Android

The integrated `human12` phone screenshot showed the same reply twice. Its peer verified a matching encrypted event, not the number of distinct events. The current driver sends once, requires one distinct encrypted phone event ID in the observed room timeline (repeated sync delivery of that ID is allowed), one matching decrypted row in the peer and one visible non-composer reply on the phone. An incomplete timeline or duplicate row fails. `human14` stopped at emulator startup, not at this check. The private launcher now signals readiness only after starting its own ADB server; this ordering change does not establish the earlier failure's cause.

`human16` reached `reply-checkpoint` after Alice verified one distinct encrypted event ID, one matching decrypted row and the outsider denial. No Android checkpoint was retained. That stage alone cannot distinguish a duplicate from a missing reply, wrong view, accessibility failure or peer shutdown failure. It does not explain the previous site's screenshot. The revised procedure waits for peer shutdown before checking the phone, distinguishes `reply-duplicate` from `reply-missing`, and requires two independent phone observations with one reply each. It checks the unique draft and settled Send position before the single tap. It never waits out a duplicate, reopens the room to hide one, or repeats the send.

In `human18`, after one settled send tap, Alice's browser observed one distinct encrypted event ID and one decrypted reply, verified the denial, and exited. The phone then failed `reply-duplicate` (multiple matching accessibility nodes). There is no failure screenshot. This is consistent with [Matrix Rust SDK #7432](https://github.com/matrix-org/matrix-rust-sdk/issues/7432), not proof of its cause or a second server write.

Chat and LiveKit now pin the same [Element X 26.12.0](https://github.com/element-hq/element-x-android/releases/tag/v26.12.0) F-Droid x86_64 release (202612004), SHA-256 `e5108e9a64f5746eedab1192f24258daf02cf812c43982bad06c768221babdae`, same signer. Its SDK 26.12.02 uses [058d6ce64](https://github.com/matrix-org/matrix-rust-sdk/blob/058d6ce64b4cfa815fc7e4074392243108f5e5a3/crates/matrix-sdk/src/event_cache/caches/room/mod.rs#L481-L503) with [ordered timeline updates](https://github.com/matrix-org/matrix-rust-sdk/pull/7468); SDK 26.10.15 in the previous APK uses [97a1589b7](https://github.com/matrix-org/matrix-rust-sdk/blob/97a1589b70bd122c1d66e0d68ea008d8554076a5/crates/matrix-sdk/src/event_cache/caches/room/mod.rs#L442-L463), which releases the lock before notifying listeners. Checked the release dependencies, embedded library revision strings and signing certificate. No retry, page refresh or relaxed reply check accompanies the pin change. Earlier passes do not qualify the new APK.

These are new sites and blank AVDs, not repeats against the browser sites. The receipt identifies the app's encrypted reply by the event Alice actually decrypted. In direct mode the Custom Tab must submit Bob's native MAS login and the real MAS consent before the native chat can count. In SSO mode the Custom Tab visits the private Keycloak issuer through MAS. All nonmember denials in this table are on Web in the **same** room as that app's reply.

| Run | Mode | VM ready | Android reply read back by Alice | Nonmember join | Exit |
|---|---|---:|---|---:|---:|
| AS1 | SSO | 155.0 s | `$9NBv7tl4MNMU5pbIW7eX0wL1pEWTBaLlkpypYjEKfMI` | 403 | 0 |
| AS2 | SSO | 151.1 s | `$gvHXkDU9vzFNGDGGTmskle6JLu5IaRrQXQvfKso2Gog` | 403 | 0 |
| <a id="android-direct-1"></a>AD1 | Direct | 78.0 s | `$TSsMWbK1gJ1bC6QJsK2CPwbjdN0qkVGf88Fby4mYv-A` | 403 | 0 |
| <a id="android-direct-2"></a>AD2 | Direct | 46.0 s | `$Q9gnGqmvDMTyHbPWSVayIJWCWBkBodqu3gK0nmt7b-Q` | 403 | 0 |

**Accounting:** eight zero exits, eight distinct rooms and sixteen distinct encrypted event IDs. Separate browser and mobile sites per repetition. Pilot runs without the self-profile grant, runs that did not finish device verification or sign-out, and Custom Tab or onboarding timeouts are excluded. No live site was changed.

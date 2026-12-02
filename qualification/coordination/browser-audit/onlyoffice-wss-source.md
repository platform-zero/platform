# ONLYOFFICE: private HTTPS and native WebSocket review

**Source finding, not browser support or admission.** Reviewed stock Chromium [153.0.8010.52](https://chromium.googlesource.com/chromium/src/+/refs/tags/153.0.8010.52/), matching the upstream version of the pinned Debian Chromium package (`153.0.8010.52-1~deb13u1`). This is a source comparison, not an attestation that an embedder integration is present in our pinned binary. No browser, archive, held image, or editor was run for this review.

## Current route

- The canonical r10 Office APP route goes to `onlyoffice-front:8443`, with the supplied Office CA and upstream TLS name `onlyoffice-front`; the guest rebases the browser name to `office.p0.home.arpa`. `graph/resources/fragments/v3/onlyoffice/r1/fragment.yaml` separates the Caddy-facing `onlyoffice-web` from the Files peer `office-data`.
- `OfficeRuntime.nginxConf` terminates Office upstream TLS and proxies the HTTP/1.1 `Upgrade` and `Connection` fields to DocService. This boundary can inspect the received HTTP headers; it does not know the browser's initiating document. It cannot recover that fact from Origin, destination, a document key, or a guest-provided header. The server-side Files callback and ledger are separate from the browser channel.
- The held `editorBoundary` is a policy model. Its `frame`, `frameURL` and `origin` inputs must not be accepted from the page or from a probe. Playwright's public socket interception and Chromium's nonblocking CDP Network notification do not supply this handoff. The shared browser socket rule stays closed.

## Smallest candidate worth review

The native Chromium source distinguishes two checks that can in principle be joined by a **browser-owned, per-socket object**, not by time, origin, or URL alone:

1. `WebSocketConnectorImpl::Connect` starts with browser frame and weak document identity, checks that the scoped document still exists, and passes the browser frame to `ContentBrowserClient::CreateWebSocket` if the embedder elects to intercept. A reviewed embedder would need to retain the exact Office child document and exact top Files item document (both commit identities), tie the child to the original Files-provided configuration, and refuse unknown workers, frames and stale documents **before invoking the factory**. This is not proof that pausing all child HTTP and out-of-process iframe targets is available.
2. The factory accepts a `TrustedHeaderClient` remote. `WebSocketStream` adds the real HTTP `Origin` from the browser-supplied origin; `NetworkServiceNetworkDelegate` dispatches the request to `WebSocket::OnBeforeStartTransaction`. With the header remote, that code makes an asynchronous `OnBeforeSendHeaders` decision, and `URLRequestHttpJob` starts the transaction only on success. A candidate must bind that callback to the same object created in step 1, recheck document lifetime and the exact original target, and require the actual Office Origin on the pending request without replacing headers. Missing callback, duplicate/late decision, destroyed document, redirect, observer/recovery or out-of-scope request must fail closed. Do not export raw headers or give renderers access to the trusted callback.

The upstream Chrome embedder's `WillInterceptWebSocket` selects its extensions WebRequest path when compiled and applicable to a specific frame; `GetWebSocketOptions` separately checks whether enterprise custom headers need a header client. Neither is an exposed supported callback of the current plain launcher, and neither establishes that the exact Debian binary and launch arguments provide the required two-hook association. No extension/policy or custom embedder is approved. A different reviewed browser artifact would need exact source, distro-patch/build and binary closure plus a loopback TLS control that counts zero upstream Upgrade receipts on denial, including a detached child and a same-origin wrong document. Do not enable an Enterprise policy, extension, raw header override, or substitute transport to make this case pass. The Office read-only reopen and native callback/ACL witness remain separate requirements; Seafile's original issuer hold is unchanged.

## Reviewed file pins

SHA-256 of the decoded upstream files at the tag above. Only source bytes were inspected.

| Source | SHA-256 |
| --- | --- |
| `chrome/browser/chrome_content_browser_client.cc` | `974129cdce4523abf19706ff13dd7bdaa7a4976bad4575de99de44d1c47911ca` |
| `content/browser/websockets/websocket_connector_impl.cc` | `1648a2e4c1829b4e3c2f2cd1b368715f45b81d8c61334f2cf373223dbb5a4629` |
| `content/public/browser/content_browser_client.h` | `afd7ed597dc1651a96776121d023594832df7604f7aa2833a1ec350a5f73c0f0` |
| `services/network/public/mojom/network_context.mojom` | `e1b25697dc713ee4f0a62ac4d2d99c2038e60e50e01e02a99128a9cafae63f8a` |
| `services/network/websocket.cc` | `ba63995c816e79823ee5a529bcba409e1eeed8ea6470aef88b4f7fdc8dad4493` |
| `services/network/network_service_network_delegate.cc` | `5e0a688bd95c303d9b487f0b8e6a29de0698609e50ccfecb81b3042a986ff899` |
| `net/websockets/websocket_channel.cc` | `7c3591f124f6c5b88981501207a99d63129020592c75ee7a46d3839863adc326` |
| `net/websockets/websocket_stream.cc` | `784f2191181dd85a9f22858316dc51bab4726169d9cf593cc46c0f6fc46378ee` |
| `net/url_request/url_request_http_job.cc` | `34327dc36aeca715f74441b83d6c41184c662920074dbf8a723c814541e9a64e` |

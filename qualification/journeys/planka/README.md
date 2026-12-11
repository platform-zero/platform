# Private Planka board handoff — passed twice

Planka 2.2.1, sandboxed Chromium, verified site TLS. The commissioning harness wrote the single local notice `Disposable browser test site.`. First login checks the **whole native terms payload** and the dialog before clicking Continue; it does not grant standing consent for other wording, other sites, or a product license. The [notice-only probe](NOTICE.md) doesn't count as a journey.

The commissioned administrator used the authenticated API solely to set up a private project, board, two lists and three ordinary `boardUser` accounts. Only the editor and viewer were added to the board. In its own browser session the editor created a uniquely named card in Inbox, commented in the native card dialog and selected Reviewed. A new viewer session opened the board and found the same card in Reviewed with the same comment; the native API corroborated its list ID. A third logged-in user was shown Board Not Found and Card Not Found at the exact links; authenticated reads of both IDs returned 404.

[Selection](../../../release/p0-qual-planka.json); QCOW2 `351f3b1401288a97d87c1bd860d0ce6b0a6a43226ea2a6479a9bc7e2a0206c20`.

| Site | Ready | Board | Card | Exit |
|---|---:|---|---|---:|
| 1 | 71 s | `1923751907868804102` | `1923751923555501074` | 0 |
| 2 | 69 s | `1923751892022723590` | `1923751907390653458` | 0 |

Rerun `PATH="/usr/sbin:$PATH" python3 -B qualification/journeys/planka/run.py "$image" "$private_scratch"`. Each run commissions a new VM and removes its site disk and credentials. No Android or release-wide pass implied.

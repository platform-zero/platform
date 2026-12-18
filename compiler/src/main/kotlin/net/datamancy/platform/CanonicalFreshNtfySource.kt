package net.datamancy.platform

internal object CanonicalFreshNtfySource {
    private fun closedConfig(origin: String): String = """
            listen-http: ":8080"
            base-url: "$origin"
            cache-file: /var/cache/ntfy/cache.db
            attachment-cache-dir: /var/cache/ntfy/attachments
            auth-file: /var/cache/ntfy/auth.db
            auth-default-access: deny-all
            enable-signup: false
            enable-login: false
        """.trimIndent() + "\n"

    /** No native accounts or tokens are minted by guest template rendering. */
    fun guestInputs(domain: String): Map<String, String> = mapOf("ntfy-config.yml" to closedConfig("https://ntfy.$domain"))

    // v2.35's official SPA puts its native credential in a logged WebSocket URL.
    // This bounded page does not load it: it sends a caller token once in a native
    // Authorization header, and gives ntfy alone the topic decision. No storage,
    // user linking, token minting, or alternate ACL is implemented here.
    val browserPage = """
        <!doctype html>
        <html lang="en"><meta charset="utf-8"><title>Private notifications</title>
        <h1>Private notifications</h1>
        <p>Read cached messages with your personal ntfy access token. SSO alone does not grant topic access.</p>
        <form id="poll" autocomplete="off">
        <label>Topic <input id="topic" required pattern="[A-Za-z0-9_\-]{1,64}"></label>
        <label>Personal ntfy token <input id="token" type="password" autocomplete="off" required></label>
        <button type="submit">Read cached messages</button>
        </form>
        <pre id="result" aria-live="polite"></pre>
        <script src="/p0-ntfy-client.js" defer></script>
        </html>
    """.trimIndent()

    val browserScript = """
        'use strict';
        const form = document.getElementById('poll');
        const result = document.getElementById('result');
        let inFlight = false;
        form.addEventListener('submit', async (event) => {
            event.preventDefault();
            if (inFlight) return;
            const topic = document.getElementById('topic').value;
            const field = document.getElementById('token');
            const token = field.value;
            field.value = '';
            result.textContent = '';
            if (!/^[-_A-Za-z0-9]{1,64}${'$'}/.test(topic) || !/^tk_[A-Za-z0-9]{29}${'$'}/.test(token)) {
                result.textContent = 'Enter a valid topic and personal ntfy token.';
                return;
            }
            inFlight = true;
            try {
                const reply = await fetch('/' + topic + '/json?poll=1', {
                    headers: {Authorization: 'Bearer ' + token},
                    credentials: 'same-origin', redirect: 'error', cache: 'no-store',
                    signal: AbortSignal.timeout(15000)
                });
                if (!reply.ok) {
                    result.textContent = 'Access refused or session expired.';
                    return;
                }
                const reader = reply.body.getReader();
                const decoder = new TextDecoder();
                let bytes = 0;
                let messages = '';
                for (;;) {
                    const part = await reader.read();
                    if (part.done) break;
                    bytes += part.value.byteLength;
                    if (bytes > 1048576) {
                        await reader.cancel();
                        result.textContent = 'Message read exceeded the response limit.';
                        return;
                    }
                    messages += decoder.decode(part.value, {stream: true});
                }
                result.textContent = messages + decoder.decode() || 'No cached messages.';
            } catch {
                result.textContent = 'Read failed; no request was retried.';
            } finally {
                inFlight = false;
            }
        });
    """.trimIndent()
}

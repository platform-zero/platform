package net.datamancy.platform

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Explicit guest projection only. Keep the frozen r1 fixture and recovery recipe intact. */
internal object GuestWebSearch {
    val database = GuestDatabaseRequest("corpus", setOf("searxng"), bootstrapTemplates = setOf("searxng-seed.py")) { _ ->
        add("searxng-searxng.env", SearxngRuntime.runtimeEnv() + connection)
        val settings = "searxng-settings.yml"
        val text = read(settings)
        require(text.contains("engine: sqlite\n") && text.contains("database: /corpus/documents.db"))
        update(settings) { text.substringBefore("    engine: sqlite\n") + "    engine: p0_corpus\n" +
            "    shortcut: corpus\n    categories: [general]\n    host: postgres\n    database: corpus\n" +
            "    username: corpus\n    query_str: 'SELECT title, url, content FROM documents WHERE search @@ plainto_tsquery(''simple'', %(query)s) ORDER BY title'\n" }
        update("searxng-seed.py") { noCorpus }
    }

    fun settings(original: String): String {
        val host = Regex("(?m)^  base_url: https://(websearch\\.(?:p0\\.home\\.arpa|datamancy\\.net))/$")
            .find(original)?.groupValues?.get(1) ?: error("Unexpected search origin")
        val secret = Regex("(?m)^  secret_key: '([^']+)'$").find(original)?.groupValues?.get(1)
            ?: error("Missing search secret slot")
        require(original == SearxngRuntime.guestConfigurationInputs(host, secret).getValue("searxng-settings.yml"))

        // The same catalog drives the host TLS policy and the browser's /config checks.
        // Give each adapter one primary tab: an ordinary query must not hit every service.
        val catalog = requireNotNull(javaClass.getResource("/runtime/searxng-engines.json")).readText()
        val digest = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(catalog.toByteArray()))
        val tabs = Json.parseToJsonElement(catalog).jsonObject.getValue("tabs").jsonObject
        require(tabs.keys.first() == "general")
        val entries = tabs.flatMap { (tab, engines) ->
            require(tab.matches(Regex("[a-z]+(?: [a-z]+)*")) && engines.jsonObject.size in 1..12)
            engines.jsonObject.map { (name, endpoint) ->
                require(name.matches(Regex("[a-z0-9][a-z0-9 .-]*")))
                require(endpoint.jsonPrimitive.content.matches(Regex("[a-z0-9-]+(?:\\.[a-z0-9-]+)+")))
                name to tab
            }
        }
        require(entries.distinctBy { it.first }.size == entries.size)
        val keep = entries.joinToString(", ") { "'${it.first}'" }
        return """
            # P0 search: upstream-web-v2
            # P0 search catalog: $digest
            use_default_settings:
              engines:
                keep_only: [$keep]
            general:
              debug: false
              instance_name: Platform Zero web search
            search:
              autocomplete: ''
              formats: [html, json]
              default_lang: en
            server:
              secret_key: '$secret'
              base_url: https://$host/
              method: POST
              limiter: false
              image_proxy: true
              public_instance: false
              default_http_headers:
                Content-Security-Policy: "img-src 'self' data:; connect-src 'self'; media-src 'none'; frame-src 'none'; object-src 'none'"
            preferences:
              lock: [image_proxy, autocomplete, method, favicon_resolver]
            ui:
              static_use_hash: true
            outgoing:
              request_timeout: 8.0
              max_request_timeout: 10.0
              retries: 0
              max_redirects: 2
              verify: true
              proxies: http://127.0.0.1:17891
            categories_as_tabs:
        """.trimIndent() + "\n" + tabs.keys.joinToString("") { "  '$it':\n" } + "engines:\n" +
            entries.joinToString("") { (name, tab) ->
                "  - {name: '$name', categories: ['$tab'], disabled: false, timeout: 8.0}\n"
            }
    }

    // The r1 install graph still owns its one-shot and volume. Do not initialize,
    // inspect document contents, or silently reuse state from another profile.
    const val noCorpus = "from pathlib import Path\nif any(Path('/corpus').iterdir()):\n    raise SystemExit('Expected an unused search volume')\n"
}

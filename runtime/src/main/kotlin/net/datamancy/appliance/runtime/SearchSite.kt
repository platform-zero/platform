package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Base64
import net.datamancy.appliance.contracts.ApplianceSelection
import net.datamancy.appliance.contracts.readBounded

/** A no-egress search projection. Only the health route is accessible without local guest custody. */
internal object SearchSite {
    private const val marker = "searxng-corpus-v1\n"
    private const val uid = SiteCustody.SERVICE_UID
    private val wrapper = """
        from hashlib import sha256
        from hmac import compare_digest
        from pathlib import Path
        from searx.webapp import app as native

        verifier = Path('/p0/search/auth.sha256').read_text('ascii').strip()

        def app(environ, start_response):
            header = environ.pop('HTTP_AUTHORIZATION', '')
            if environ.get('REQUEST_METHOD') == 'GET' and environ.get('PATH_INFO') == '/healthz':
                return native(environ, start_response)
            if not compare_digest(sha256(header.encode('latin-1')).hexdigest(), verifier):
                start_response('401 Unauthorized', [('Content-Type', 'text/plain'),
                    ('WWW-Authenticate', 'Basic realm="P0 local search"')])
                return [b'Unauthorized\n']
            return native(environ, start_response)
    """.trimIndent() + "\n"

    private val corpusInitializer = """
        import os, sqlite3
        os.umask(0o077)
        with sqlite3.connect('/p0/corpus/documents.db') as db:
            db.execute('CREATE VIRTUAL TABLE documents USING fts5(title, url UNINDEXED, content)')
            db.executemany('INSERT INTO documents VALUES (?, ?, ?)', [
                ('Otter habitat', 'https://example.invalid/fixture/otter', 'Synthetic river otter conservation'),
                ('Otter astronomy', 'https://example.invalid/fixture/stars', 'Synthetic otter constellation observation'),
                ('Alpine botany', 'https://example.invalid/fixture/alpine', 'Synthetic alpine flower survey'),
            ])
            if db.execute('PRAGMA integrity_check').fetchone() != ('ok',):
                raise RuntimeError('invalid corpus')
    """.trimIndent()

    private fun settings(secret: String) = """
        use_default_settings:
          engines:
            keep_only: []
        general:
          debug: false
          instance_name: P0 private search
        search:
          autocomplete: ''
          formats: [html, json]
          default_lang: en
        server:
          secret_key: '$secret'
          base_url: http://127.0.0.1:8080/
          method: GET
          limiter: false
          image_proxy: false
          public_instance: false
        outgoing:
          request_timeout: 3.0
        engines:
          - name: private corpus
            engine: sqlite
            shortcut: corpus
            categories: [general]
            database: /p0/search/documents.db
            result_type: MainResult
            query_str: 'SELECT title, url, content FROM documents WHERE documents MATCH :query ORDER BY rank'
    """.trimIndent() + "\n"

    private fun verifier(password: String): String {
        val basic = Base64.getEncoder().encodeToString("p0search:$password".encodeToByteArray())
        return MessageDigest.getInstance("SHA-256").digest("Basic $basic".encodeToByteArray()).toHexString() + "\n"
    }

    private fun validate(state: Path) {
        SiteCustody.initialized(state, marker)
        val search = state.resolve("search")
        SiteCustody.checkPath(search, 0, "rwxr-xr-x", true)
        for (name in listOf("documents.db", "settings.yml", "auth.sha256", "p0_search.py")) {
            SiteCustody.checkPath(search.resolve(name), uid, "r--------")
        }
        val passwordFile = state.resolve("fixture-password")
        SiteCustody.checkPath(passwordFile, 0, "rw-------")
        val password = readBounded(passwordFile, 65).decodeToString().removeSuffix("\n")
        require(password.matches(Regex("[a-f0-9]{64}")) &&
            readBounded(search.resolve("auth.sha256"), 65).decodeToString() == verifier(password) &&
            readBounded(search.resolve("p0_search.py"), 4096).decodeToString() == wrapper) {
            "invalid search credential or entrypoint custody"
        }
        val text = readBounded(search.resolve("settings.yml"), 4096).decodeToString()
        val secret = text.lineSequence().singleOrNull { it.startsWith("  secret_key: '") }
            ?.removePrefix("  secret_key: '")?.removeSuffix("'")
        require(secret != null && secret.matches(Regex("[a-f0-9]{64}")) && settings(secret) == text) { "invalid search settings" }
        require(Files.size(search.resolve("documents.db")) in 1..1024 * 1024) { "invalid search corpus size" }
    }

    fun prepare(state: Path) = SiteCustody.prepare(state, marker, ::validate) { work ->
        val search = Files.createDirectory(work.resolve("search"))
        SiteCustody.owner(search, uid, "rwx------")
        check(SiteCustody.quietCommand(listOf("/usr/bin/podman", "run", "--rm", "--pull=never", "--network=none",
            "--user=$uid:$uid", "--cap-drop=all", "--security-opt=no-new-privileges", "--image-volume=ignore",
            "--read-only", "--log-driver=none", "--pids-limit=32", "--memory=128m", "--memory-swap=128m", "--timeout=30",
            "--volume=$search:/p0/corpus:rw", "--entrypoint=/usr/local/searxng/.venv/bin/python",
            ApplianceSelection.SEARXNG_IMAGE, "-c", corpusInitializer), 35) != null) { "offline synthetic corpus initializer failed" }
        val password = SiteCustody.randomHex(32)
        SiteCustody.secretFile(work.resolve("fixture-password"), "$password\n")
        SiteCustody.secretFile(search.resolve("auth.sha256"), verifier(password))
        SiteCustody.secretFile(search.resolve("settings.yml"), settings(SiteCustody.randomHex(32)))
        SiteCustody.secretFile(search.resolve("p0_search.py"), wrapper)
        for (name in listOf("documents.db", "settings.yml", "auth.sha256", "p0_search.py")) {
            SiteCustody.owner(search.resolve(name), uid, "r--------")
        }
        SiteCustody.owner(search, 0, "rwxr-xr-x")
    }
}

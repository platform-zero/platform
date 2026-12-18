package net.datamancy.platform

import java.nio.file.Path

/** Native offline full-text search fixture. No public engines, autocomplete or existing user documents. */
internal object SearxngRuntime {

    /** Render the offline search configuration without issuing any TLS or generating a secret. */
    fun guestConfigurationInputs(host: String, secretTemplate: String): Map<String, String> {
        require(Regex("\\{\\{p0:hex:[a-z][a-z0-9]*(?:-[a-z0-9]+)*}}").matches(secretTemplate))
        return canonicalize(host, configurationInputs(secretTemplate)).filterKeys { it != "searxng-searxng.env" }
    }

    private fun canonicalize(host: String, inputs: Map<String, String>): Map<String, String> =
        inputs.mapKeys { (key, _) -> "searxng-$key" }
        .mapValues { (key, value) -> when (key) {
            "searxng-settings.yml" -> {
                require("base_url: https://search:8443/" in value)
                value.replace("base_url: https://search:8443/", "base_url: https://$host/")
            }
            "searxng-nginx.conf" -> {
                require("server_name search;" in value)
                value.replace("server_name search;", "server_name search $host;")
            }
            else -> value
        } }

    fun runtimeEnv(): String = "SEARXNG_SETTINGS_PATH=/run/secrets/settings.yml\n__SEARXNG_SETTINGS_PATH=/run/secrets/settings.yml\nSEARXNG_DATA_PATH=/tmp\nGRANIAN_INTERFACE=wsgi\nGRANIAN_HOST=0.0.0.0\nGRANIAN_PORT=8080\nGRANIAN_WORKERS=1\nPYTHONDONTWRITEBYTECODE=1\n"

    private fun configurationInputs(secret: String): Map<String, String> = mapOf(
        "searxng.env" to runtimeEnv(),
        "settings.yml" to """
            use_default_settings:
              engines:
                keep_only: []
            general:
              debug: false
              instance_name: Platform Zero private search fixture
            search:
              autocomplete: ''
              formats: [html, json]
              default_lang: en
            server:
              secret_key: '$secret'
              base_url: https://search:8443/
              method: POST
              limiter: false
              image_proxy: false
              public_instance: false
            ui:
              static_use_hash: true
            outgoing:
              request_timeout: 3.0
            engines:
              - name: private corpus
                engine: sqlite
                shortcut: corpus
                categories: [general]
                database: /corpus/documents.db
                result_type: MainResult
                query_str: 'SELECT title, url, content FROM documents WHERE documents MATCH :query ORDER BY rank'
        """.trimIndent() + "\n",
        "seed.py" to """
            import os, sqlite3
            from pathlib import Path
            if not __debug__:
                raise SystemExit('Optimized Python refused')
            root = Path('/corpus')
            target = root / 'documents.db'
            pending = root / 'documents.pending'
            if target.exists() or pending.exists():
                raise SystemExit('Existing corpus or interrupted initialization retained')
            os.umask(0o077)
            db = sqlite3.connect(pending)
            db.execute('CREATE VIRTUAL TABLE documents USING fts5(title, url UNINDEXED, content)')
            rows = [
                ('Otter habitat', 'https://example.invalid/fixture/otter', 'Synthetic river otter conservation and wetland habitat'),
                ('Otter astronomy', 'https://example.invalid/fixture/stars', 'Synthetic otter constellation observation'),
                ('Alpine botany', 'https://example.invalid/fixture/alpine', 'Synthetic alpine flower survey'),
            ] + [('Quasar note %02d' % i, 'https://example.invalid/fixture/quasar-%02d' % i, 'Synthetic quasar spectrum number %d' % i) for i in range(12)]
            db.executemany('INSERT INTO documents(title,url,content) VALUES(?,?,?)', rows)
            db.commit()
            if db.execute('PRAGMA integrity_check').fetchone() != ('ok',):
                raise SystemExit('Corpus integrity check failed')
            db.close()
            with pending.open('rb') as stream:
                os.fsync(stream.fileno())
            os.rename(pending, target)
            descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        """.trimIndent() + "\n",
        "nginx.conf" to """
            worker_processes 1;
            pid /tmp/nginx.pid;
            error_log /tmp/nginx-error.log warn;
            events { worker_connections 512; }
            http {
                access_log off;
                client_body_temp_path /tmp/body;
                proxy_temp_path /tmp/proxy;
                fastcgi_temp_path /tmp/fastcgi;
                uwsgi_temp_path /tmp/uwsgi;
                scgi_temp_path /tmp/scgi;
                server { listen 8080; location = /healthz { return 200 'ready'; } location / { return 404; } }
                server {
                    listen 8443 ssl;
                    server_name search;
                    ssl_certificate /run/secrets/web.pem;
                    ssl_certificate_key /run/secrets/web-key.pem;
                    ssl_protocols TLSv1.2 TLSv1.3;
                    client_max_body_size 64k;
                    location / {
                        proxy_pass http://searxng:8080;
                        proxy_set_header Host ${'$'}http_host;
                        proxy_set_header X-Forwarded-Proto https;
                        proxy_set_header X-Forwarded-For ${'$'}remote_addr;
                    }
                }
            }
        """.trimIndent() + "\n"
    )
}

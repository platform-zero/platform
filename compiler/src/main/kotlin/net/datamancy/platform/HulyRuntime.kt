package net.datamancy.platform

import kotlinx.serialization.json.*

/** Exact private v0.7.426 cohort. V2 Kafka is native mTLS with a localhost-only app bridge. */
internal object HulyRuntime {
    const val SEARCH_BASE = "docker.io/library/elasticsearch@sha256:55a0901f558968fb615d25032fdbeb9c6dd112d8ead05b830b1da4326e2f482b"
    const val SEARCH_IMAGE = "localhost/p0v3-huly-elasticsearch@sha256:b07456315f9a55e5940a4da24e5d5a0ab6293f8c8cf0f6ae2c826f0b739ae133"
    const val SEARCH_ID = "f033c63bad3eee3f7d3bc02066a0fbc4d69c527081a37889cc42485da9fa955c"
    const val KVS_BASE = "docker.io/hardcoreeng/hulykvs@sha256:73f268e2f42ab9c41b805b574d9ab583cfab063e7d7573df450b00ebb895ff7e"
    const val KVS_IMAGE = "localhost/p0v3-huly-kvs@sha256:889f824034e49ce6b4666d3dcb343930e1b8b4f3bea3234cec9394bfef09d503"
    const val KVS_ID = "3e9534dc7a9d41510464518422d15f8d0a88b5ee1d0c336f1a5e061388592aef"
    const val CADDY_BASE = "docker.io/library/caddy@sha256:04913b1da43339a40ad1ea87827d70a576ac5aa6cf674c6e24fdca675887533a"
    const val CADDY_IMAGE = "localhost/p0v3-huly-caddy@sha256:12aaf65164cae642f31c1434d19ff3fd83cea5bb2e03ecaf473308b594ef47b9"
    const val CADDY_ID = "dba10c44979358e71c0e6893e72b8788724ba663786d3c09c12e353b41d47776"
    private fun resource(name: String): String = requireNotNull(javaClass.getResourceAsStream("/runtime/$name")).bufferedReader().use { it.readText() }

    private fun serviceInputs(db: String, jwt: String, objectKey: String, esBootstrap: String,
        esAdmin: String, esApp: String, title: String = "Private Huly Fixture",
        integrationLocation: String = "in this private fixture"): Map<String, String> {
        val dbUrl = "postgresql://huly:$db@cockroach:26257/huly?sslmode=verify-full"
        val storage = "minio|objects?accessKey=p0v3huly&secretKey=$objectKey"
        val common = env("HOME" to "/tmp", "NODE_ENV" to "production", "NODE_EXTRA_CA_CERTS" to "/run/secrets/backend-ca.pem", "SERVER_SECRET" to jwt,
            "SECRET" to jwt, "QUEUE_CONFIG" to "redpanda:9092", "STATS_URL" to "http://stats:4900",
            "FRONT_URL" to "https://huly:8443", "ACCOUNTS_URL" to "http://account:3000", "MODEL_ENABLED" to "*", "DISABLE_SIGNUP" to "true",
            "OTEL_SDK_DISABLED" to "true", "OTEL_LOGGER_ENABLED" to "false", "ENABLE_CONSOLE" to "false")
        val result = linkedMapOf<String, String>()
        result["cockroach.env"] = cockroachEnv()
        result["database.sql"] = "SET CLUSTER SETTING diagnostics.reporting.enabled = false;\nCREATE USER huly WITH PASSWORD '$db';\nCREATE DATABASE huly OWNER huly;\n"
        result["elastic.env"] = elasticEnv()
        result["elastic-bootstrap.env"] = result.getValue("elastic.env") + env("ES_BOOTSTRAP_PASSWORD" to esBootstrap)
        result["search-init.env"] = "HOME=/tmp\n"
        result["search-bootstrap.json"] = buildJsonObject { put("bootstrap", esBootstrap); put("admin", esAdmin); put("application", esApp) }.toString()
        result["elasticsearch.yml"] = """
            cluster.name: p0v3-private-huly
            network.host: 0.0.0.0
            discovery.type: single-node
            node.store.allow_mmap: false
            path.logs: /tmp/es-logs
            xpack.security.enabled: true
            xpack.security.http.ssl.enabled: true
            xpack.security.http.ssl.key: es-node-key.pem
            xpack.security.http.ssl.certificate: es-node.pem
            xpack.security.http.ssl.certificate_authorities: [es-ca.pem]
            xpack.security.transport.ssl.enabled: true
            xpack.security.transport.ssl.key: es-node-key.pem
            xpack.security.transport.ssl.certificate: es-node.pem
            xpack.security.transport.ssl.certificate_authorities: [es-ca.pem]
            xpack.ml.enabled: false
            xpack.monitoring.exporters.fixture_disabled.type: local
            xpack.monitoring.exporters.fixture_disabled.enabled: false
            ingest.geoip.downloader.enabled: false
        """.trimIndent() + "\n"
        result["objects.env"] = env("HOME" to "/tmp", "MINIO_ROOT_USER" to "p0v3huly", "MINIO_ROOT_PASSWORD" to objectKey, "MINIO_BROWSER" to "off", "MINIO_UPDATE" to "off", "MINIO_CALLHOME_ENABLE" to "off")
        result["redpanda.yaml"] = """
            redpanda:
              data_directory: /state
              node_id: 0
              seed_servers: []
              rpc_server: {address: 0.0.0.0, port: 33145}
              advertised_rpc_api: {address: redpanda, port: 33145}
              kafka_api: [{address: 0.0.0.0, port: 9092}]
              advertised_kafka_api: [{address: redpanda, port: 9092}]
              admin: [{address: 0.0.0.0, port: 9644}]
              developer_mode: true
              enable_metrics_reporter: false
              storage_min_free_bytes: 16777216
              default_topic_replications: 1
              default_topic_partitions: 1
        """.trimIndent() + "\n"
        for ((id, port) in mapOf("account" to 3000, "workspace" to 0, "transactor" to 3333, "collaborator" to 3078, "rekoni" to 4004, "fulltext" to 4700, "stats" to 4900, "front" to 8080)) {
            result["$id.env"] = common + env("SERVER_PORT" to port.toString(), "PORT" to port.toString(), "ACCOUNT_PORT" to port.toString(), "COLLABORATOR_PORT" to port.toString()) +
                if (id in setOf("account", "workspace", "transactor", "fulltext")) env("DB_URL" to dbUrl, "ACCOUNTS_DB_URL" to dbUrl, "TRANSACTOR_URL" to "ws://transactor:3333;wss://huly:8443/_transactor", "FULLTEXT_URL" to "http://fulltext:4700") else ""
        }
        for (id in listOf("account", "workspace", "transactor", "collaborator", "fulltext", "front")) result["$id.env"] = result.getValue("$id.env") + env("STORAGE_CONFIG" to storage)
        result["fulltext.env"] = result.getValue("fulltext.env") + env("FULLTEXT_DB_URL" to "https://huly:$esApp@elastic:9200", "ELASTIC_INDEX_NAME" to "huly_storage_index", "REKONI_URL" to "http://rekoni:4004")
        result["front.env"] = result.getValue("front.env").lineSequence().filter { it.isNotEmpty() && !it.startsWith("ACCOUNTS_URL=") && !it.startsWith("STATS_URL=") }.joinToString("\n", postfix = "\n") + env("ACCOUNTS_URL" to "https://huly:8443/_accounts", "ACCOUNTS_URL_INTERNAL" to "http://account:3000", "COLLABORATOR_URL" to "wss://huly:8443/_collaborator", "REKONI_URL" to "https://huly:8443/_rekoni", "STATS_URL" to "https://huly:8443/_stats", "UPLOAD_URL" to "/files", "TITLE" to title, "DEFAULT_LANGUAGE" to "en", "DESKTOP_UPDATES_CHANNEL" to "0.7.426", "DISABLED_FEATURES" to "auto-translate,mailboxes", "GMAIL_URL" to "https://huly:8443/_unavailable/gmail", "CALENDAR_URL" to "https://huly:8443/_unavailable/calendar", "TELEGRAM_URL" to "https://huly:8443/_unavailable/telegram")
        result["kvs.env"] = env("HULY_DB_CONNECTION" to "postgresql://huly:$db@127.0.0.1:26257/huly?sslmode=disable", "HULY_TOKEN_SECRET" to jwt, "RUST_LOG" to "warn", "HOME" to "/tmp")
        result["huly-search-init.js"] = resource("huly-search-init.js")
        result["huly-timers.cjs"] = timersSource()
        result["huly-kvs-proxy.cjs"] = kvsProxySource()
        result["web.env"] = webEnv()
        result["caddyfile"] = """
            {
              admin off
              auto_https off
              servers {
                strict_sni_host on
              }
            }
            http://:8080 {
              respond /healthz "ready" 200
              respond 404
            }
            https://huly:8443 {
              tls /run/secrets/web.pem /run/secrets/web-key.pem
              route {
              @foreign {
                header Origin *
                not header Origin https://huly:8443
              }
              respond @foreign 403
              handle /_unavailable/* {
                respond "Optional integration not deployed $integrationLocation" 503
              }
              handle_path /_accounts* {
                reverse_proxy account:3000 {
                  header_up -X-Client-Network-Position
                  header_down Set-Cookie "(.*)" "${'$'}1; Secure"
                }
              }
              handle_path /_transactor/* {
                reverse_proxy transactor:3333
              }
              @collaboration path /_collaborator /_collaborator/*
              handle @collaboration {
                uri strip_prefix /_collaborator
                reverse_proxy collaborator:3078
              }
              handle_path /_rekoni/* {
                reverse_proxy rekoni:4004
              }
              handle_path /_stats/* {
                reverse_proxy stats:4900
              }
              handle {
                reverse_proxy front:8080
              }
              }
            }
        """.trimIndent() + "\n"
        return result
    }

    /** The r1 probes retain two pre-namespace HTTPS peer names. Bind the SAME probes to
     * the names already used by the canonical service commands, guest DNS and TLS leaves. */
    fun guestProbe(process: String, probe: List<String>): List<String> {
        val peer = when (process) {
            "huly-cockroach" -> "cockroach"
            "huly-elastic", "huly-elastic-config-init" -> "elastic"
            else -> return probe
        }
        val short = "https://$peer:"
        require(probe.size == 3 && probe.take(2) == listOf("/bin/sh", "-ec") && short in probe.last())
        return probe.dropLast(1) + probe.last().replace(short, "https://huly-$peer:")
    }

    fun guestSiteInputs(publicOrigin: String, hex: (String) -> String): Map<String, String> {
        val siteFiles = serviceInputs(hex("huly-db"), hex("huly-jwt"), hex("huly-objects"),
            hex("huly-es-bootstrap"), hex("huly-es-admin"), hex("huly-es-app"), title = "Private Huly",
            integrationLocation = "at this private site") -
            setOf("cockroach.env", "elastic.env", "web.env", "huly-timers.cjs", "huly-kvs-proxy.cjs", "redpanda.yaml")
        return scopedInputs(siteFiles, publicOrigin) + mapOf(
            // The pinned broker's asynchronous file I/O rejects the squashfs bind (EINVAL).
            // Render identical, verified bytes on P0SITE ext4; mount read-only, with no change to mTLS or fsync.
            "huly-redpanda.yaml" to canonicalRedpandaYaml(),
            "huly-huly-search-init.js" to siteFiles.getValue("huly-search-init.js")
                .replace("hostname: 'elastic'", "hostname: 'huly-elastic'"),
            "huly-bootstrap-users.json" to "[]\n",
            "huly-huly-bootstrap.js" to migrationOnlyBootstrapSource(),
            "huly-huly-loopback.cjs" to resource("huly-loopback.cjs")
                .replace("do not expose its temporary signup API", "bind its native migration probe to loopback"))
    }

    // getRegionInfo already waits for the pinned account server's native migrations.
    // Keep the same readiness, bounded probe and shutdown checks, but never enable signup.
    private fun migrationOnlyBootstrapSource(): String {
        val source = resource("huly-bootstrap.js")
        val enrollment = "  assert.equal(users.length, 3);"
        val child = "  const child = spawn("
        val writes = "    console.log('Native account migrations ready; beginning one-shot synthetic signup.');"
        val cleanup = "  } finally {"
        val invocation = "main().catch("
        require(enrollment in source && child in source.substringAfter(enrollment) &&
            writes in source && cleanup in source.substringAfter(writes) && invocation in source)
        return (source.substringBefore(enrollment) + "  assert.deepEqual(users, []);\n" +
            child + source.substringAfter(child).substringBefore(writes) +
            cleanup + source.substringAfter(writes).substringAfter(cleanup))
            .replace("DISABLE_SIGNUP: 'false'", "DISABLE_SIGNUP: 'true'")
            .replace("TCP readiness alone does not establish this; never spend a signup write's timeout on migrations.",
                "TCP readiness alone does not establish that migrations completed.")
            .replace("Three native synthetic identities provisioned; no credentials emitted.", "Native account migrations ready; no accounts enrolled.")
            // The Kafka preload is owned by this parent, not by the native account child.
            // Keep it alive through native shutdown, then close it on success or failure.
            .replace(invocation, "main().finally(() => require('/run/secrets/huly-kafka-bridge.cjs').stopBootstrap()).catch(")
    }

    private val kafkaClients = setOf("account", "workspace", "transactor", "collaborator", "rekoni", "fulltext", "front", "stats")

    private fun scopedInputs(inputs: Map<String, String>, publicOrigin: String) =
        inputs.mapKeys { (name, _) -> "huly-$name" }.mapValues { (name, original) ->
            when (name) {
                "huly-cockroach.env", "huly-elastic.env", "huly-web.env", "huly-huly-timers.cjs" -> original
                "huly-huly-kvs-proxy.cjs" -> canonicalKvsProxySource(original)
                "huly-caddyfile" -> scopePeers(original).replace("not header Origin https://huly:8443",
                    "not header Origin $publicOrigin")
                else -> scopePeers(original).replace("https://huly:8443", publicOrigin)
                    .replace("wss://huly:8443", "wss://${publicOrigin.removePrefix("https://")}")
                    .replace("QUEUE_CONFIG=huly-redpanda:9092", "QUEUE_CONFIG=127.0.0.1:9092") +
                    if (name.removePrefix("huly-").removeSuffix(".env") in kafkaClients) "HULY_KAFKA_BRIDGE=v2\n" else ""
            }
        }

    private fun env(vararg pairs: Pair<String, String>) = pairs.joinToString("\n", postfix = "\n") { (key, value) ->
        require(!value.contains('\n') && !value.contains('\r'))
        "$key=$value"
    }

    fun cockroachEnv(): String = env("HOME" to "/tmp", "GOMAXPROCS" to "2", "COCKROACH_SKIP_ENABLING_DIAGNOSTIC_REPORTING" to "true")
    fun elasticEnv(): String = env("ES_PATH_CONF" to "/configuration", "ES_JAVA_OPTS" to "-Xms512m -Xmx512m", "HOME" to "/tmp")
    fun webEnv(): String = "HOME=/tmp\nXDG_DATA_HOME=/tmp/data\nXDG_CONFIG_HOME=/tmp/config\n"
    fun timersSource(): String = resource("huly-timers.cjs")
    // Canonical mounts use the short target names; huly-* are source input names only.
    fun kafkaBridgeSource(): String = resource("huly-kafka-bridge.cjs").replace("/run/secrets/huly-rp-", "/run/secrets/rp-")
    private fun kvsProxySource(): String = resource("huly-kvs-proxy.cjs")

    private val peers = listOf("cockroach", "elastic", "objects", "redpanda", "stats", "account", "workspace",
        "transactor", "collaborator", "rekoni", "fulltext", "front", "kvs")

    private fun scopePeers(original: String): String = peers.fold(original) { content, peer ->
        content.replace("$peer:", "huly-$peer:")
    }.replace("minio|objects?", "minio|huly-objects?")

    fun canonicalKvsProxySource(original: String = kvsProxySource()): String = scopePeers(original)
        .replace("host: 'cockroach'", "host: 'huly-cockroach'")
        .replace("servername: 'cockroach'", "servername: 'huly-cockroach'")

    fun canonicalRedpandaYaml(): String = """
            redpanda:
              data_directory: /state
              node_id: 0
              seed_servers: []
              rpc_server: {address: 127.0.0.1, port: 33145}
              advertised_rpc_api: {address: 127.0.0.1, port: 33145}
              kafka_api: [{name: local, address: 0.0.0.0, port: 9092, authentication_method: mtls_identity}]
              kafka_api_tls:
                - name: local
                  enabled: true
                  require_client_auth: true
                  key_file: /run/secrets/rp-node-key.pem
                  cert_file: /run/secrets/rp-node.pem
                  truststore_file: /run/secrets/rp-ca.pem
              advertised_kafka_api: [{name: local, address: 127.0.0.1, port: 9092}]
              admin: [{address: 127.0.0.1, port: 9644}]
              enable_sasl: false
              kafka_enable_authorization: true
              kafka_mtls_principal_mapping_rules: ["RULE:^CN=(huly-kafka|huly-bootstrap)(,.*|$)/$1/"]
              superusers: [huly-bootstrap]
              developer_mode: true
              enable_metrics_reporter: false
              storage_min_free_bytes: 16777216
              default_topic_replications: 1
              default_topic_partitions: 1
    """.trimIndent() + "\n"

}

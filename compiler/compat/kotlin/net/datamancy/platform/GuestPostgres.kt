package net.datamancy.platform

/** Fresh guest only. One DB, login, CA-verified connection and private network per application.
 * Never materialize an admin credential in an application or attach it to db-admin. */
internal object GuestPostgres {
    private const val ca = "postgres-ca.pem"
    private const val trust = "/run/secrets/$ca"
    private const val bootstrap = "db-admin"
    private val apps = mapOf(
        "donetick" to App("donetick", setOf("donetick-actors-init", "donetick")),
        "grafana" to App("grafana", setOf("grafana")),
        "jupyterhub" to App("jupyterhub", setOf("hub-controller")),
        "homeassistant" to App("recorder", setOf("homeassistant")),
        "crowdsec" to App("crowdsec", setOf("crowdsec-guard-init", "guard")),
        "mastodon-rss-publisher" to App("rss", setOf("mastodon-rss-state-init", "mastodon-rss-account-bootstrap", "mastodon-rss-publisher")),
        "searxng" to App("corpus", setOf("searxng")))
    val audit = apps.map { (product, app) -> Triple(product, app.db, listOf(app.db)) }
    fun required(product: String) = product in apps
    fun enabled(f: GraphFragment) = apps[f.product]?.let { it.init in f.install.processes } == true

    private data class App(val db: String, val consumers: Set<String>) {
        val init = "$db-db-init"
        val admin = "$db-db-admin.env"
        val setup = "$db-db-setup.sql"
        val network = "$db-pg"
        val password = "{{p0:hex:postgres-$db}}"
        val url = "postgresql+psycopg2://$db:$password@postgres:5432/$db?sslmode=verify-full&sslrootcert=$trust"
        fun connection() = "PGHOST=postgres\nPGPORT=5432\nPGDATABASE=$db\nPGUSER=$db\nPGPASSWORD=$password\nPGSSLMODE=verify-full\nPGSSLROOTCERT=$trust\n"
        fun provision(seedCorpus: Boolean = true): String {
            // No IF NOT EXISTS or reset. Unknown or partial commissioning is never retried.
            val sql = """
                \getenv credential P0_DB_PASSWORD
                CREATE ROLE $db LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'credential';
                CREATE DATABASE $db TEMPLATE template0 ENCODING 'UTF8';
                REVOKE ALL ON DATABASE $db FROM PUBLIC;
                GRANT CONNECT ON DATABASE $db TO $db;
                \connect $db
                REVOKE ALL ON SCHEMA public FROM PUBLIC;
                GRANT USAGE ON SCHEMA public TO $db;
            """.trimIndent() + "\n"
            return sql + when (db) {
                "corpus" -> corpusTable + (if (seedCorpus) corpusFixtures else "") + "GRANT SELECT ON documents TO corpus;\n"
                "rss" -> rssSql
                else -> "GRANT CREATE ON SCHEMA public TO $db;\nGRANT TEMPORARY ON DATABASE $db TO $db;\n"
            }
        }
    }

    fun project(f: GraphFragment, webOnly: Boolean = false): GraphFragment {
        val app = apps[f.product] ?: return f
        if (f.product == "searxng" && webOnly) return f
        with(app) {
            require("postgres" !in f.providers && f.processes.map { it.id }.containsAll(consumers))
            val create = FragmentProcess(init, "postgres-timescale", 999, oneShot = true, networks = listOf(bootstrap),
                environmentFile = admin, entrypoint = "/usr/lib/postgresql/17/bin/psql",
                command = listOf("-X", "-v", "ON_ERROR_STOP=1", "-f", "/run/secrets/$setup"),
                files = listOf(RuntimeFile(ca, trust), RuntimeFile(setup, "/run/secrets/$setup")))
            val extra = mutableListOf(
                FragmentInput(admin, f.product, FragmentInputPurpose.BOOTSTRAP, listOf(init)),
                FragmentInput(setup, f.product, FragmentInputPurpose.BOOTSTRAP, listOf(init)),
                FragmentInput(ca, "postgres", FragmentInputPurpose.RUNTIME, listOf(init) + consumers))
            if (db == "rss") extra += FragmentInput("rss-db.env", f.product, FragmentInputPurpose.RUNTIME, consumers.toList())
            if (db == "recorder") extra += FragmentInput("recorder-db.env", f.product, FragmentInputPurpose.RUNTIME, consumers.toList())
            val inputs = f.inputs.map { i -> when {
                db == "recorder" && i.name == "homeassistant-homeassistant.env" -> i.copy(consumers = i.consumers - consumers)
                else -> i
            } }
            val clients = f.processes.map { p -> if (p.id !in consumers) p else p.copy(
                networks = p.networks + network, files = p.files + RuntimeFile(ca, trust),
                // A Debian reboot uses the same units as the first boot. Never
                // rely on the separate RESTORE projection to protect Recorder.
                command = if (db == "recorder") {
                    require(p.entrypoint == "/usr/local/bin/python3" && p.command == listOf("-m", "homeassistant", "--config", "/config"))
                    listOf("-IB", "/run/secrets/recovery-guard.py")
                } else p.command,
                environmentFile = when (db) {
                    "rss" -> "rss-db.env"
                    "recorder" -> "recorder-db.env"
                    else -> requireNotNull(p.environmentFile)
                }) }
            fun phase(g: FragmentPhaseGraph, install: Boolean): FragmentPhaseGraph {
                val deps = g.dependencies.mapValues { (id, old) ->
                    if (id in consumers) old + (if (install) init else "postgres") else old
                }
                val access = clients.filter { it.id in consumers && it.id in g.processes }.map { p ->
                    RuntimeDatabaseAccess(p.id, "postgres", "postgres", db, db, requireNotNull(p.environmentFile), network)
                }
                val overrides = g.processOverrides.mapValues { (id, cold) -> when (id) {
                    "hub-controller" -> cold.copy(command = cold.command.map { it.replace("test -s /state/hub.sqlite; test ! -L /state/hub.sqlite; ", "") })
                    "homeassistant" -> cold.copy(clearEnvironmentFile = false)
                    else -> cold
                } }
                return g.copy(processes = if (install) listOf(init) + g.processes else g.processes,
                    dependencies = if (install) deps + (init to listOf("postgres")) else deps,
                    databaseAccess = g.databaseAccess + access, processOverrides = overrides)
            }
            return f.copy(providers = f.providers + "postgres", artifacts = f.artifacts + "postgres-timescale",
                networks = f.networks + listOf(bootstrap, network),
                providerNetworks = f.providerNetworks + ("postgres" to listOf(bootstrap, network)),
                inputs = inputs + extra, processes = listOf(create) + clients,
                install = phase(f.install, true), restore = phase(f.restore, false)).validate()
        }
    }

    /** Site rendering is the only producer of credentials. Render before alternate roster templates. */
    fun render(fragments: List<GraphFragment>, files: MutableMap<String, String>) {
        fun add(file: String, content: String) { require(files.put(file, content) == null) { "Duplicate database output $file" } }
        fun append(file: String, content: String) { files[file] = files.getValue(file).trimEnd('\n') + "\n" + content }
        fun replace(file: String, old: String, new: String) {
            val original = files.getValue(file)
            require(original.split(old).size == 2) { "Unexpected database configuration in $file" }
            files[file] = original.replace(old, new)
        }
        for (f in fragments.filter(::enabled)) with(apps.getValue(f.product)) {
            add(admin, "PGHOST=postgres\nPGDATABASE=postgres\nPGUSER=postgres\nPGPASSWORD={{p0:hex:postgres-admin}}\n" +
                "PGSSLMODE=verify-full\nPGSSLROOTCERT=$trust\nP0_DB_PASSWORD=$password\n")
            add(setup, provision())
            when (db) {
                "donetick" -> {
                    for (env in listOf("donetick-runtime.env", "donetick-actor-enroll.env")) append(env, "P0_DB_PASSWORD=$password\n")
                }
                "grafana" -> {
                    val env = if (GuestGrafanaAuth.wired(f)) GuestGrafanaAuth.env else "grafana-runtime.env"
                    if (env != GuestGrafanaAuth.env) add(env, CanonicalLocalServiceInputs.grafanaEnvironment(
                        "{{p0:hex:grafana-admin}}", "{{p0:hex:grafana-signing}}"))
                    append(env, "GF_DATABASE_TYPE=postgres\nGF_DATABASE_HOST=postgres:5432\nGF_DATABASE_NAME=grafana\n" +
                        "GF_DATABASE_USER=grafana\nGF_DATABASE_PASSWORD=$password\nGF_DATABASE_SSL_MODE=verify-full\n" +
                        "GF_DATABASE_CA_CERT_PATH=$trust\nGF_DATABASE_MAX_OPEN_CONN=10\n")
                }
                "jupyterhub" -> {
                    add("jupyterhub-hub.env", JupyterHubRuntime.controllerEnvironment().trimEnd('\n') + "\nP0_HUB_DB_URL=$url\n")
                    replace("jupyterhub-hub-config.py", "'sqlite:////state/hub.sqlite'", "os.environ.pop('P0_HUB_DB_URL')")
                }
                "recorder" -> {
                    val subject = if (GuestHomeAuth.wired(f)) GuestIdentitySiteInputs.OWNER_SUBJECT else "native"
                    add("recorder-db.env", files.getValue("homeassistant-homeassistant.env").trimEnd('\n') +
                        "\nP0_RECORDER_URL=$url\nP0_HOME_OWNER=$subject\n")
                    replace("homeassistant-configuration.yaml", "\nrecorder:\n", "\nrecorder:\n  db_url: !env_var P0_RECORDER_URL\n")
                }
                "crowdsec" -> {
                    append("crowdsec-crowdsec.env", "P0_DB_PASSWORD=$password\n")
                    replace("crowdsec-crowdsec.yaml", "type: sqlite\n  db_path: /data/crowdsec.db",
                        "type: postgresql\n  host: postgres\n  port: 5432\n  db_name: crowdsec\n  user: crowdsec\n" +
                        "  password: '\${P0_DB_PASSWORD}'\n  sslmode: verify-full\n  ssl_ca_cert: $trust\n  max_open_conns: 6")
                }
                "rss" -> add("rss-db.env", connection())
                "corpus" -> {
                    add("searxng-searxng.env", SearxngRuntime.runtimeEnv() + connection())
                    val settings = "searxng-settings.yml"
                    val text = files.getValue(settings)
                    require(text.contains("engine: sqlite\n") && text.contains("database: /corpus/documents.db"))
                    files[settings] = text.substringBefore("    engine: sqlite\n") + "    engine: p0_corpus\n" +
                        "    shortcut: corpus\n    categories: [general]\n    host: postgres\n    database: corpus\n" +
                        "    username: corpus\n    query_str: 'SELECT title, url, content FROM documents WHERE search @@ plainto_tsquery(''simple'', %(query)s) ORDER BY title'\n"
                    files["searxng-seed.py"] = GuestWebSearch.noCorpus
                }
                else -> error("No reviewed connection settings for $db")
            }
        }
    }

    // The owner profile uses the same read-only role and schema, without lab documents.
    fun operatorCorpus(original: String): String {
        val corpus = apps.getValue("searxng")
        require(original == corpus.provision()) { "Unknown corpus bootstrap" }
        return corpus.provision(seedCorpus = false)
    }

    private val corpusTable = """
        CREATE TABLE documents(title text PRIMARY KEY, url text NOT NULL, content text NOT NULL,
            search tsvector GENERATED ALWAYS AS (to_tsvector('simple', title || ' ' || content)) STORED);
    """.trimIndent() + "\n"
    private val corpusFixtures = """
        INSERT INTO documents(title,url,content) VALUES
            ('Otter habitat','https://example.invalid/fixture/otter','Synthetic river otter conservation and wetland habitat'),
            ('Otter astronomy','https://example.invalid/fixture/stars','Synthetic otter constellation observation'),
            ('Alpine botany','https://example.invalid/fixture/alpine','Synthetic alpine flower survey');
        INSERT INTO documents(title,url,content) SELECT 'Quasar note ' || lpad(i::text,2,'0'),
            'https://example.invalid/fixture/quasar-' || lpad(i::text,2,'0'), 'Synthetic quasar spectrum number ' || i
            FROM generate_series(0,11) AS i;
    """.trimIndent() + "\n"
    private val rssSql = """
        CREATE TABLE custody (slot integer PRIMARY KEY CHECK(slot = 1), fingerprint text NOT NULL);
        CREATE TABLE baseline (account text PRIMARY KEY);
        CREATE TABLE seen (account text NOT NULL, item text NOT NULL, PRIMARY KEY(account, item));
        CREATE TABLE delivery (account text NOT NULL, item text NOT NULL, key text NOT NULL,
            remote_id text, PRIMARY KEY(account, item));
        GRANT SELECT, INSERT ON custody, baseline, seen, delivery TO rss;
        GRANT UPDATE(remote_id) ON delivery TO rss;
    """.trimIndent() + "\n"
}

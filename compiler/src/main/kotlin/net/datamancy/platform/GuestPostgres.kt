package net.datamancy.platform

/** Fresh guest only. One DB, login, CA-verified connection and private network per application.
 * Never materialize an admin credential in an application or attach it to db-admin. */
internal object GuestPostgres {
    private const val ca = "postgres-ca.pem"
    private const val trust = "/run/secrets/$ca"
    private const val bootstrap = GuestBootstrapLinks.network
    fun bootstrapJob(product: String) = apps.getValue(product).init
    private val apps = guestDatabases.entries.associate { (ref, request) -> ref.split('/')[1] to App(ref, request) }
    val audit = apps.map { (product, app) -> Triple(product, app.db, listOf(app.db)) }
    fun required(product: String) = product in apps
    fun enabled(f: GraphFragment) = apps[f.product]?.let { it.init in f.install.processes } == true

    private class App(val ref: String, val request: GuestDatabaseRequest) {
        val db = request.db
        val consumers = request.consumers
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
            require(ref.endsWith("/r${f.revision}")) { "Unreviewed PostgreSQL revision for ${f.product}" }
            require("postgres" !in f.providers && f.processes.map { it.id }.containsAll(consumers))
            val create = FragmentProcess(init, "postgres-timescale", 999, oneShot = true, networks = listOf(bootstrap),
                environmentFile = admin, entrypoint = "/usr/lib/postgresql/17/bin/psql",
                command = listOf("-X", "-v", "ON_ERROR_STOP=1", "-f", "/run/secrets/$setup"),
                files = listOf(RuntimeFile(ca, trust), RuntimeFile(setup, "/run/secrets/$setup")))
            val extra = mutableListOf(
                FragmentInput(admin, f.product, FragmentInputPurpose.BOOTSTRAP, listOf(init)),
                FragmentInput(setup, f.product, FragmentInputPurpose.BOOTSTRAP, listOf(init)),
                FragmentInput(ca, "postgres", FragmentInputPurpose.RUNTIME, listOf(init) + consumers))
            request.environment?.let { extra += FragmentInput(it, f.product, FragmentInputPurpose.RUNTIME, consumers.toList()) }
            val inputs = f.inputs.map { i -> if (i.name == request.replaces) i.copy(consumers = i.consumers - consumers) else i }
            val clients = f.processes.map { p -> if (p.id !in consumers) p else p.copy(
                networks = p.networks + network, files = p.files + RuntimeFile(ca, trust),
                command = request.guard?.let { guard ->
                    require(p.entrypoint == guard.entrypoint && p.command == guard.command)
                    guard.guarded
                } ?: p.command,
                environmentFile = request.environment ?: requireNotNull(p.environmentFile)) }
            fun phase(g: FragmentPhaseGraph, install: Boolean): FragmentPhaseGraph {
                val deps = g.dependencies.mapValues { (id, old) ->
                    if (id in consumers) old + (if (install) init else "postgres") else old
                }
                val access = clients.filter { it.id in consumers && it.id in g.processes }.map { p ->
                    RuntimeDatabaseAccess(p.id, "postgres", "postgres", db, db, requireNotNull(p.environmentFile), network)
                }
                val overrides = g.processOverrides.mapValues { (id, cold) -> when {
                    id == "hub-controller" -> cold.copy(command = cold.command.map { it.replace("test -s /state/hub.sqlite; test ! -L /state/hub.sqlite; ", "") })
                    id in consumers && request.guard != null -> cold.copy(clearEnvironmentFile = false)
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
        for (f in fragments.filter(::enabled)) with(apps.getValue(f.product)) {
            add(admin, "PGHOST=postgres\nPGDATABASE=postgres\nPGUSER=postgres\nPGPASSWORD={{p0:hex:postgres-admin}}\n" +
                "PGSSLMODE=verify-full\nPGSSLROOTCERT=$trust\nP0_DB_PASSWORD=$password\n")
            add(setup, provision())
            val client = GuestDatabaseFiles(f, request, files, password, url, trust, connection())
            request.configure(client, f)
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

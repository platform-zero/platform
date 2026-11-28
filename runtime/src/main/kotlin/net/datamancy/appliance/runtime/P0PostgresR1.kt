package net.datamancy.appliance.runtime

/** Fixed first-boot policy for the new p0-postgres-timescale/r1 product, not historical postgres-timescale/r4.
 * Deliberately not dispatched until two clean OCI builds have been reviewed and an exact config ID is pinned.
 * No inputs here are graph-provided SQL, GUCs, role names, paths, or credential material.
 */
internal object P0PostgresR1 {
    const val osUid = 999 // postgres identity in the locked Debian amd64 base.
    const val serverName = "postgres-timescale"
    const val port = 5432
    const val database = "p0_ts_fixture"
    private const val owner = "p0_ts_owner"

    enum class Actor(val sqlName: String) {
        WRITER("p0_ts_writer"),
        OTHER("p0_ts_other"),
    }

    // Mount only site-owned cluster and server PKI in the server. Never mount client passwords there.
    val settings = """
        listen_addresses = '*'
        port = $port
        unix_socket_directories = '/tmp'
        unix_socket_permissions = 0700
        hba_file = '/p0/data/pg_hba.conf'
        ssl = on
        ssl_cert_file = '/p0/tls/server.pem'
        ssl_key_file = '/p0/tls/server.key'
        ssl_min_protocol_version = 'TLSv1.2'
        password_encryption = 'scram-sha-256'
        shared_preload_libraries = 'timescaledb'
        timescaledb.telemetry_level = 'off'
        max_connections = 24
        shared_buffers = '64MB'
        log_statement = 'none'
        log_min_error_statement = 'panic'
    """.trimIndent() + "\n"

    val hba = """
        local all postgres peer
        local all all reject
        hostssl $database ${Actor.entries.joinToString(",") { it.sqlName }} all scram-sha-256
        host all all all reject
    """.trimIndent() + "\n"

    /** Only bootstrap OS postgres uses the socket, offline during a one-time staged site creation.
     * Accept SCRAM verifiers, not plaintext; the caller must feed SQL over stdin and suppress output.
     */
    fun bootstrap(verifiers: Map<Actor, String>): String {
        require(verifiers.keys == Actor.entries.toSet() && verifiers.values.toSet().size == Actor.entries.size)
        require(verifiers.values.all { it.length <= 192 && it.matches(scram) }) { "invalid PostgreSQL SCRAM verifier" }
        val actors = Actor.entries.joinToString("\n            ") { actor ->
            "CREATE ROLE ${actor.sqlName} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS " +
                "PASSWORD '${verifiers.getValue(actor)}';"
        }
        return """
            CREATE ROLE $owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
            $actors
            REVOKE CONNECT, TEMP ON DATABASE postgres FROM PUBLIC;
            REVOKE CONNECT, TEMP ON DATABASE template1 FROM PUBLIC;
            CREATE DATABASE $database OWNER $owner;
            REVOKE ALL ON DATABASE $database FROM PUBLIC;
            GRANT CONNECT ON DATABASE $database TO ${Actor.WRITER.sqlName}, ${Actor.OTHER.sqlName};
            \connect $database postgres
            REVOKE ALL ON SCHEMA public FROM PUBLIC;
            CREATE EXTENSION timescaledb WITH SCHEMA public VERSION '2.31.0';
            CREATE SCHEMA fixture AUTHORIZATION $owner;
            REVOKE ALL ON SCHEMA fixture FROM PUBLIC;
            CREATE TABLE fixture.sample(ts timestamptz NOT NULL, value integer NOT NULL);
            SELECT public.create_hypertable('fixture.sample', public.by_range('ts'));
            ALTER TABLE fixture.sample OWNER TO $owner;
            GRANT USAGE ON SCHEMA fixture TO ${Actor.WRITER.sqlName};
            GRANT SELECT, INSERT ON TABLE fixture.sample TO ${Actor.WRITER.sqlName};
        """.trimIndent() + "\n"
    }

    /** No IP SAN or unverified fallback; resolve serverName only on the private dependency segment. */
    fun libpq(actor: Actor): List<String> = listOf(
        "host=$serverName", "port=$port", "dbname=$database", "user=${actor.sqlName}",
        "sslmode=verify-full", "sslrootcert=/p0/ca.pem", "passfile=/p0/client.pgpass", "connect_timeout=3",
    )

    private val scram = Regex("SCRAM-SHA-256\\$4096:[A-Za-z0-9+/]{21}[AQgw]==\\$[A-Za-z0-9+/]{43}=:[A-Za-z0-9+/]{43}=")
}

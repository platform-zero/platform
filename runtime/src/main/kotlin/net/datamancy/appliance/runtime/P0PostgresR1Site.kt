package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import net.datamancy.appliance.contracts.readBounded

/** Fixed, currently quarantined initializer. Caller must hold the verified P0SITE activation lock. */
internal object P0PostgresR1Site {
    private const val marker = "p0-postgres-timescale-apache-r1\n"
    private const val uid = P0PostgresR1.osUid
    // A candidate receipt is NOT review. Only a future reviewed source change may add a pin here.
    private val reviewed = emptySet<Image>()
    private val rng = SecureRandom()

    data class Image(val manifest: String, val config: String) {
        init { require(listOf(manifest, config).all { it.matches(Regex("sha256:[a-f0-9]{64}")) }) }
    }

    private fun identity(site: UUID, image: Image) = "$site\n${image.manifest}\n${image.config}\n"

    internal data class Layout(private val root: Path) {
        val cluster: Path get() = root.resolve("cluster")
        val tls: Path get() = root.resolve("tls")
        val clients: Path get() = root.resolve("clients")
        fun pass(actor: P0PostgresR1.Actor): Path = clients.resolve("${actor.sqlName}.pgpass")
        fun serverMounts() = listOf(
            "$cluster:/p0/data:rw", "${tls.resolve("server.pem")}:/p0/tls/server.pem:ro",
            "${tls.resolve("server.key")}:/p0/tls/server.key:ro",
        )
        fun clientMounts(actor: P0PostgresR1.Actor) = listOf(
            "${tls.resolve("ca.pem")}:/p0/ca.pem:ro", "${pass(actor)}:/p0/client.pgpass:ro",
        )
    }

    // Local-only, non-execution bootstrap policy. psql input arrives via the container's stdin.
    internal val bootstrapCommand = """
        set -eu
        umask 077
        PATH=/usr/lib/postgresql/17/bin:/usr/bin:/bin
        export PATH
        socket=${'$'}(mktemp -d /tmp/p0-pg.XXXXXXXX)
        initdb -D /p0/data --locale=C --encoding=UTF8 --username=postgres --auth-local=peer --auth-host=reject
        pg_ctl -D /p0/data -w -t 20 -l "${'$'}socket/server.log" \
          -o "-c listen_addresses='' -c unix_socket_directories=${'$'}socket -c unix_socket_permissions=0700 -c ssl=off -c shared_preload_libraries=timescaledb -c timescaledb.telemetry_level=off -c log_statement=none -c log_min_error_statement=panic" start
        trap 'pg_ctl -D /p0/data -m fast -w -t 15 stop' EXIT
        psql -X -q -v ON_ERROR_STOP=1 -h "${'$'}socket" -U postgres -d postgres
        pg_ctl -D /p0/data -m fast -w -t 15 stop
        trap - EXIT
    """.trimIndent()

    fun prepare(state: Path, site: UUID, selected: Image) {
        // Refuse before inspecting state, allocating secrets or executing any command.
        require(selected in reviewed) { "P0 PostgreSQL OCI has not been reviewed" }
        require(state.isAbsolute && state == state.normalize() && state.fileName.toString() == "p0-postgres-timescale")
        SiteCustody.prepare(state, marker, { validate(it, site, selected) }) { work ->
            val layout = Layout(work)
            SiteCustody.owner(Files.createDirectory(layout.cluster), uid, "rwx------")
            SiteCustody.owner(Files.createDirectory(layout.clients), 0, "rwx------")
            SiteCustody.owner(Files.createDirectory(layout.tls), 0, "rwxr-xr-x")
            generateTls(layout)
            val verifiers = P0PostgresR1.Actor.entries.associateWith { actor ->
                val password = SiteCustody.randomHex(32)
                val salt = ByteArray(16).also(rng::nextBytes)
                write(layout.pass(actor), pgpass(actor, password), uid)
                scram(password, salt)
            }
            val command = listOf("/usr/bin/podman", "run", "-i", "--rm", "--pull=never", "--timeout=75", "--network=none",
                "--user=$uid:$uid", "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges", "--pids-limit=128",
                "--memory=384m", "--memory-swap=384m", "--image-volume=ignore", "--unsetenv-all", "--log-driver=none",
                "--tmpfs=/tmp:rw,nodev,nosuid,noexec,size=32m,mode=1777", "--volume=${layout.cluster}:/p0/data:rw",
                "--entrypoint=/bin/sh", selected.config.removePrefix("sha256:"), "-ec", bootstrapCommand)
            check(SiteCustody.quietCommand(command, 85, input = P0PostgresR1.bootstrap(verifiers)) != null) {
                "P0 PostgreSQL offline bootstrap failed"
            }
            val hba = layout.cluster.resolve("pg_hba.conf")
            val conf = layout.cluster.resolve("postgresql.conf")
            val auto = layout.cluster.resolve("postgresql.auto.conf")
            for (path in listOf(hba, conf, auto)) {
                SiteCustody.checkPath(path, uid, "rw-------")
                Files.delete(path)
            }
            write(hba, P0PostgresR1.hba, uid)
            write(conf, P0PostgresR1.settings, uid)
            write(auto, "", uid)
            write(work.resolve("identity"), identity(site, selected), 0)
        }
    }

    internal fun validate(root: Path, site: UUID, image: Image, owner: Int = 0, service: Int = uid) {
        val layout = Layout(root)
        SiteCustody.checkPath(root, owner, "rwx------", true)
        fun exact(path: Path, user: Int, value: String) {
            SiteCustody.checkPath(path, user, "rw-------")
            require(readBounded(path, 4096).decodeToString() == value) { "P0 PostgreSQL state identity or config mismatch" }
        }
        exact(root.resolve("initialized"), owner, marker)
        exact(root.resolve("identity"), owner, identity(site, image))
        SiteCustody.checkPath(layout.cluster, service, "rwx------", true)
        SiteCustody.checkPath(layout.cluster.resolve("global"), service, "rwx------", true)
        SiteCustody.checkPath(layout.cluster.resolve("global/pg_control"), service, "rw-------")
        exact(layout.cluster.resolve("PG_VERSION"), service, "17\n")
        exact(layout.cluster.resolve("pg_hba.conf"), service, P0PostgresR1.hba)
        exact(layout.cluster.resolve("postgresql.conf"), service, P0PostgresR1.settings)
        exact(layout.cluster.resolve("postgresql.auto.conf"), service, "")
        require(!Files.exists(layout.cluster.resolve("postmaster.pid"), NOFOLLOW_LINKS)) { "cluster was not stopped cleanly" }
        SiteCustody.checkPath(layout.tls, owner, "rwxr-xr-x", true)
        SiteCustody.checkPath(layout.tls.resolve("ca.pem"), owner, "rw-r--r--")
        SiteCustody.checkPath(layout.tls.resolve("server.pem"), owner, "rw-r--r--")
        SiteCustody.checkPath(layout.tls.resolve("server.key"), service, "rw-------")
        require(!Files.exists(layout.tls.resolve("ca.key"), NOFOLLOW_LINKS)) { "unexpected retained CA private key" }
        SiteCustody.checkPath(layout.clients, owner, "rwx------", true)
        val seen = mutableSetOf<String>()
        for (actor in P0PostgresR1.Actor.entries) {
            val path = layout.pass(actor)
            SiteCustody.checkPath(path, service, "rw-------")
            val line = readBounded(path, 192).decodeToString()
            val password = line.substringAfterLast(':').removeSuffix("\n")
            require(line == pgpass(actor, password) && seen.add(password)) { "invalid or shared PostgreSQL credential" }
        }
    }

    internal fun pgpass(actor: P0PostgresR1.Actor, password: String): String {
        require(password.matches(Regex("[a-f0-9]{64}")))
        return "${P0PostgresR1.serverName}:${P0PostgresR1.port}:${P0PostgresR1.database}:${actor.sqlName}:$password\n"
    }

    internal fun scram(password: String, salt: ByteArray): String {
        require(password.matches(Regex("[a-f0-9]{64}")) && salt.size == 16)
        val encoder = Base64.getEncoder()
        val spec = PBEKeySpec(password.toCharArray(), salt, 4096, 256)
        val salted = try { SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded }
        finally { spec.clearPassword() }
        try {
            val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(salted, "HmacSHA256")) }
            val stored = MessageDigest.getInstance("SHA-256").digest(mac.doFinal("Client Key".encodeToByteArray()))
            val server = mac.doFinal("Server Key".encodeToByteArray())
            return "SCRAM-SHA-256\$4096:${encoder.encodeToString(salt)}\$${encoder.encodeToString(stored)}:${encoder.encodeToString(server)}"
        } finally { salted.fill(0) }
    }

    private fun write(path: Path, value: String, owner: Int) {
        SiteCustody.secretFile(path, value)
        SiteCustody.owner(path, owner, "rw-------")
    }

    private fun generateTls(layout: Layout) {
        val temp = Files.createTempDirectory(Path.of("/run"), "p0-pg-tls-")
        try {
            fun ssl(vararg args: String) = check(SiteCustody.quietCommand(listOf("/usr/bin/openssl", *args), 25) != null) {
                "P0 PostgreSQL TLS initialization failed"
            }
            val ca = layout.tls.resolve("ca.pem")
            val server = layout.tls.resolve("server.pem")
            val key = layout.tls.resolve("server.key")
            val caKey = temp.resolve("ca.key")
            val csr = temp.resolve("server.csr")
            val ext = temp.resolve("server.ext")
            val dns = P0PostgresR1.serverName
            SiteCustody.secretFile(ext, "subjectAltName=DNS:$dns\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n")
            ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "3650", "-subj", "/CN=P0 Postgres CA",
                "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "$caKey", "-out", "$ca")
            ssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=$dns", "-keyout", "$key", "-out", "$csr")
            ssl("x509", "-req", "-sha256", "-days", "825", "-in", "$csr", "-CA", "$ca", "-CAkey", "$caKey",
                "-set_serial", "0x${SiteCustody.randomHex(16)}", "-extfile", "$ext", "-out", "$server")
            ssl("verify", "-purpose", "sslserver", "-verify_hostname", dns, "-CAfile", "$ca", "$server")
            SiteCustody.owner(ca, 0, "rw-r--r--")
            SiteCustody.owner(server, 0, "rw-r--r--")
            SiteCustody.owner(key, uid, "rw-------")
        } finally { SiteCustody.deleteUnfollowed(temp) }
    }
}

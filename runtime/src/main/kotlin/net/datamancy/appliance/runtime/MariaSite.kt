package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import net.datamancy.appliance.contracts.ApplianceSelection
import net.datamancy.appliance.runtime.SiteCustody.checkPath
import net.datamancy.appliance.runtime.SiteCustody.owner
import net.datamancy.appliance.runtime.SiteCustody.quietCommand
import net.datamancy.appliance.runtime.SiteCustody.randomHex
import net.datamancy.appliance.runtime.SiteCustody.secretFile

/** Fixed guest code, not a parameterized script runner. No secret bytes in args, output, or signed inputs. */
internal object MariaSite {
    private const val uid = SiteCustody.SERVICE_UID
    private const val marker = "mariadb-tls-v1\n"
    private val podman = listOf("/usr/bin/podman", "run", "--rm", "--pull=never", "--user=$uid:$uid",
        "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges", "--image-volume=ignore",
        "--unsetenv-all", "--pids-limit=128", "--memory=384m", "--memory-swap=384m", "--log-driver=none")

    internal fun checkExisting(state: Path) {
        SiteCustody.initialized(state, marker)
        checkPath(state.resolve("data"), uid, "rwx------", true)
        require(Files.isDirectory(state.resolve("data/mysql"), NOFOLLOW_LINKS)) { "MariaDB system database missing" }
        checkPath(state.resolve("tls"), 0, "rwxr-xr-x", true)
        checkPath(state.resolve("tls/ca.pem"), 0, "rw-r--r--")
        checkPath(state.resolve("tls/server.pem"), 0, "rw-r--r--")
        checkPath(state.resolve("tls/server.key"), uid, "rw-------")
        checkPath(state.resolve("clients"), 0, "rwx------", true)
        listOf("p0health", "p0app").forEach { checkPath(state.resolve("clients/$it.cnf"), uid, "rw-------") }
    }

    fun prepare(state: Path) = SiteCustody.prepare(state, marker, ::checkExisting) { work ->
        val transient = Files.createTempDirectory(Path.of("/run"), "p0-maria-")
        try {
            val data = Files.createDirectory(work.resolve("data"))
            owner(data, uid, "rwx------")
            val tls = Files.createDirectory(work.resolve("tls"))
            owner(tls, 0, "rwxr-xr-x")
            val clients = Files.createDirectory(work.resolve("clients"))
            owner(clients, 0, "rwx------")
            fun ssl(vararg args: String) {
                check(quietCommand(listOf("/usr/bin/openssl", *args), 25) != null) { "MariaDB local TLS provisioning failed" }
            }
            val caKey = transient.resolve("ca.key")
            val csr = transient.resolve("server.csr")
            val ext = transient.resolve("server.ext")
            secretFile(ext, "subjectAltName=DNS:mariadb,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n")
            ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "3650",
                "-subj", "/CN=P0 site MariaDB CA", "-keyout", "$caKey", "-out", "$tls/ca.pem")
            ssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=mariadb", "-keyout", "$tls/server.key", "-out", "$csr")
            ssl("x509", "-req", "-sha256", "-days", "825", "-in", "$csr", "-CA", "$tls/ca.pem", "-CAkey", "$caKey",
                "-set_serial", "0x${randomHex(16)}", "-extfile", "$ext", "-out", "$tls/server.pem")
            owner(tls.resolve("ca.pem"), 0, "rw-r--r--")
            owner(tls.resolve("server.pem"), 0, "rw-r--r--")
            owner(tls.resolve("server.key"), uid, "rw-------")

            fun actor(name: String): String {
                val password = randomHex(32)
                val cnf = clients.resolve("$name.cnf")
                secretFile(cnf, "[client]\nuser=$name\npassword=$password\nprotocol=tcp\nport=3306\nconnect-timeout=3\n" +
                    "ssl\nssl-ca=/p0/ca.pem\nssl-verify-server-cert\n")
                owner(cnf, uid, "rw-------")
                val sha1 = MessageDigest.getInstance("SHA-1") // MariaDB native-password verifier, not TLS or file authentication.
                return "*" + sha1.digest(sha1.digest(password.encodeToByteArray())).toHexString().uppercase()
            }
            val health = actor("p0health")
            val app = actor("p0app")
            val sql = transient.resolve("init.sql")
            secretFile(sql, """
                CREATE DATABASE p0_fixture;
                CREATE TABLE p0_fixture.witness (id INT PRIMARY KEY, value VARBINARY(80) NOT NULL);
                FLUSH PRIVILEGES;
                CREATE USER 'p0health'@'%' IDENTIFIED BY PASSWORD '$health' REQUIRE SSL;
                CREATE USER 'p0app'@'%' IDENTIFIED BY PASSWORD '$app' REQUIRE SSL;
                GRANT SELECT, INSERT, UPDATE, DELETE ON p0_fixture.* TO 'p0app'@'%';
            """.trimIndent() + "\n")
            owner(sql, uid, "rw-------")
            check(quietCommand(podman + listOf("--timeout=75", "--network=none", "--volume=$data:/p0/data:rw",
                "--volume=$sql:/p0/init.sql:ro", "--entrypoint=/usr/bin/mariadb-install-db", ApplianceSelection.MARIADB_IMAGE,
                "--no-defaults", "--datadir=/p0/data", "--skip-test-db", "--skip-name-resolve", "--force",
                "--auth-root-authentication-method=socket", "--auth-root-socket-user=root", "--extra-file=/p0/init.sql",
                "--general-log=0", "--skip-log-bin", "--innodb-buffer-pool-size=32M"), 90) != null) {
                "MariaDB offline database initializer failed"
            }
        } finally {
            SiteCustody.deleteUnfollowed(transient)
        }
    }

    /** Single fixed schema contract. Socket authority never enters a consumer container. */
    enum class Consumer(val schema: String) {
        BOOKSTACK("bookstack");
        val migrateUser get() = "${schema}_migrate"
        val runtimeUser get() = "${schema}_runtime"
    }

    private fun admin(sql: String, capture: Boolean = false): String {
        val command = listOf("/usr/bin/podman", "exec", "--user=0:0", "-i", "p0-slice-mariadb",
            "/usr/bin/mariadb", "--no-defaults", "--protocol=socket", "--socket=/tmp/mariadb.sock", "--user=root",
            "--batch", "--skip-column-names")
        return checkNotNull(quietCommand(command, 12, capture = capture, input = sql + "\n")) {
            "MariaDB scoped authority operation failed"
        }
    }

    fun register(consumer: Consumer, migrationPassword: String, runtimePassword: String) {
        check(migrationPassword != runtimePassword)
        fun verifier(password: String): String {
            require(password.matches(Regex("[a-f0-9]{64}")))
            val sha = MessageDigest.getInstance("SHA-1")
            return "*" + sha.digest(sha.digest(password.encodeToByteArray())).toHexString().uppercase()
        }
        val schema = consumer.schema
        val migrate = consumer.migrateUser
        val runtime = consumer.runtimeUser
        check(admin("SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='$schema';" +
            "SELECT COUNT(*) FROM mysql.user WHERE User IN ('$migrate','$runtime');", capture = true) == "0\n0\n") {
            "refusing to adopt an existing MariaDB schema or principal"
        }
        admin("""
            CREATE DATABASE `$schema` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
            CREATE USER '$migrate'@'%' IDENTIFIED BY PASSWORD '${verifier(migrationPassword)}' REQUIRE SSL ACCOUNT LOCK;
            CREATE USER '$runtime'@'%' IDENTIFIED BY PASSWORD '${verifier(runtimePassword)}' REQUIRE SSL;
            GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP, INDEX, REFERENCES ON `$schema`.* TO '$migrate'@'%';
            GRANT SELECT, INSERT, UPDATE, DELETE ON `$schema`.* TO '$runtime'@'%';
        """.trimIndent())
    }

    fun withMigration(consumer: Consumer, action: () -> Unit) {
        val account = "'${consumer.migrateUser}'@'%'"
        admin("ALTER USER $account ACCOUNT UNLOCK;")
        try { action() } finally { admin("ALTER USER $account ACCOUNT LOCK;") }
    }

    fun ready(state: Path) {
        checkExisting(state)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(35)
        do {
            val reply = quietCommand(podman + listOf("--timeout=6", "--network=container:p0-slice-mariadb",
                "--volume=$state/clients/p0health.cnf:/p0/client.cnf:ro", "--volume=$state/tls/ca.pem:/p0/ca.pem:ro",
                "--entrypoint=/usr/bin/mariadb", ApplianceSelection.MARIADB_IMAGE,
                "--defaults-file=/p0/client.cnf", "--host=127.0.0.1", "--batch", "--skip-column-names",
                "--execute=SELECT CURRENT_USER(); SHOW SESSION STATUS LIKE 'Ssl_cipher'"), 8, capture = true)
            if (reply?.matches(Regex("p0health@%\\nSsl_cipher\\t[A-Za-z0-9_-]+\\n")) == true) return
            Thread.sleep(500)
        } while (System.nanoTime() < deadline)
        error("MariaDB scoped TLS readiness did not pass")
    }

}

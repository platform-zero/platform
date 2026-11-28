package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class P0PostgresR1SiteTest {
    private val site = UUID.fromString("b231a788-e833-48a0-bd69-e7bdf979beaa")
    private val selected = P0PostgresR1Site.Image("sha256:${"a".repeat(64)}", "sha256:${"b".repeat(64)}")
    private val actors = P0PostgresR1.Actor.entries
    private val pass = "0".repeat(64)

    @Test
    fun noCandidateMayInitializeOrTouchState() {
        // Even a structurally correct candidate is not a trusted signed appliance selection.
        val error = assertFailsWith<IllegalArgumentException> { P0PostgresR1Site.prepare(Path.of("not-a-site"), site, selected) }
        assertEquals("P0 PostgreSQL OCI has not been reviewed", error.message)
        assertFalse(P0PostgresR1Site.bootstrapCommand.contains("--auth-local=trust"))
        assertTrue(P0PostgresR1Site.bootstrapCommand.contains("listen_addresses=''"))
        assertTrue(P0PostgresR1Site.bootstrapCommand.contains("--auth-local=peer"))
    }

    @Test
    fun scramMatchesIndependentVectorAndMountsCannotCrossActors() {
        val vector = P0PostgresR1Site.scram(pass, ByteArray(16) { it.toByte() })
        assertEquals("SCRAM-SHA-256\$4096:AAECAwQFBgcICQoLDA0ODw==\$JvlLte+lA+K5J1z0BzXnyZ06mBIobpzMkKlpr7MwQJ0=:" +
            "sNrrana4V8z8leEhN0XFYNbiZGmvhDF+yWs7DKrsNoA=", vector)
        val second = P0PostgresR1Site.scram(pass, ByteArray(16) { (it + 1).toByte() })
        val sql = P0PostgresR1.bootstrap(mapOf(actors[0] to vector, actors[1] to second))
        assertFalse(sql.contains(pass))
        assertTrue(sql.encodeToByteArray().size <= 4096)
        val layout = P0PostgresR1Site.Layout(Path.of("/var/lib/p0/state/p0-postgres-timescale"))
        assertFalse(layout.serverMounts().any { "pgpass" in it })
        for (actor in actors) {
            val other = actors.single { it != actor }.sqlName
            assertFalse(layout.clientMounts(actor).any { other in it || "server.key" in it || ":rw" in it })
            assertTrue(layout.clientMounts(actor).any { actor.sqlName in it })
        }
        assertFailsWith<IllegalArgumentException> { P0PostgresR1Site.pgpass(actors[0], "x\n*") }
    }

    @Test
    fun retainedStateRejectsWrongSiteImageCredentialsConfigAndFilesystemAliases() {
        val root = Files.createTempDirectory("p0-postgres-layout-test")
        try {
            val user = Files.getAttribute(root, "unix:uid") as Int
            val layout = P0PostgresR1Site.Layout(root)
            fun mode(path: Path, permissions: String) = Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(permissions))
            fun file(path: Path, text: String, permissions: String = "rw-------") {
                Files.writeString(path, text)
                mode(path, permissions)
            }
            fun validate(siteId: UUID = site, image: P0PostgresR1Site.Image = selected) =
                P0PostgresR1Site.validate(root, siteId, image, user, user)
            for (p in listOf(layout.cluster, layout.cluster.resolve("global"), layout.tls, layout.clients)) {
                Files.createDirectory(p)
                mode(p, if (p == layout.tls) "rwxr-xr-x" else "rwx------")
            }
            file(root.resolve("initialized"), "p0-postgres-timescale-apache-r1\n")
            file(root.resolve("identity"), "$site\n${selected.manifest}\n${selected.config}\n")
            file(layout.cluster.resolve("PG_VERSION"), "17\n")
            file(layout.cluster.resolve("global/pg_control"), "fixture")
            file(layout.cluster.resolve("pg_hba.conf"), P0PostgresR1.hba)
            file(layout.cluster.resolve("postgresql.conf"), P0PostgresR1.settings)
            file(layout.cluster.resolve("postgresql.auto.conf"), "")
            file(layout.tls.resolve("ca.pem"), "fixture", "rw-r--r--")
            file(layout.tls.resolve("server.pem"), "fixture", "rw-r--r--")
            file(layout.tls.resolve("server.key"), "fixture")
            for (actor in actors) file(layout.pass(actor), P0PostgresR1Site.pgpass(actor, actor.ordinal.toString().repeat(64)))
            validate()
            file(layout.pass(actors[1]), P0PostgresR1Site.pgpass(actors[1], pass))
            assertFailsWith<IllegalArgumentException> { validate() }
            file(layout.pass(actors[1]), P0PostgresR1Site.pgpass(actors[1], "1".repeat(64)))
            validate()
            assertFailsWith<IllegalArgumentException> { validate(UUID.randomUUID()) }
            assertFailsWith<IllegalArgumentException> { validate(image = selected.copy(config = selected.manifest)) }
            val overrides = layout.cluster.resolve("postgresql.auto.conf")
            file(overrides, "ssl=off\n")
            assertFailsWith<IllegalArgumentException> { validate() }
            file(overrides, "")
            val broken = layout.pass(actors[0])
            file(broken, P0PostgresR1Site.pgpass(actors[1], pass))
            assertFailsWith<IllegalArgumentException> { validate() }
            file(broken, P0PostgresR1Site.pgpass(actors[0], pass), "rw-r--r--")
            assertFailsWith<IllegalArgumentException> { validate() }
            mode(broken, "rw-------")
            val alias = root.resolve("alias")
            Files.createLink(alias, broken)
            assertFailsWith<IllegalArgumentException> { validate() }
            Files.delete(alias)
            Files.delete(broken)
            Files.createSymbolicLink(broken, layout.pass(actors[1]))
            assertFailsWith<IllegalArgumentException> { validate() }
        } finally { SiteCustody.deleteUnfollowed(root) }
    }
}

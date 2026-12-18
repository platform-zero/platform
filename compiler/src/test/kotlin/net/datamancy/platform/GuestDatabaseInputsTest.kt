package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class GuestDatabaseInputsTest {
    private fun fragment(ref: String): GraphFragment =
        requireNotNull(javaClass.getResourceAsStream("/fragments/$ref/fragment.yaml"))
            .use { GraphFragment.lint(it.readAllBytes()) }

    private fun env(text: String) = text.lineSequence().filter { it.isNotEmpty() }
        .associate { it.substringBefore('=') to it.substringAfter('=') }

    @Test fun `only selected declared non-PEM database inputs are rendered`() {
        val postgres = fragment("v2/postgres/r1")
        val forgejo = fragment("v2/forgejo/r5")
        val maria = fragment("v3/mariadb/r2")
        val selected = listOf(forgejo, maria, postgres)
        val inputs = GuestDatabaseInputs.forSelection(selected)
        assertEquals(setOf("postgres-bootstrap.env", "postgres-hba.conf", "forgejo-db-admin.env",
            "forgejo-migration.env", "forgejo-migration.ini", "forgejo-runtime.env", "forgejo-runtime.ini",
            "mariadb-bootstrap.env", "mariadb-health.env", "mariadb-seafile-grants.env",
            "mariadb-bookstack-grants.env", "mariadb-erp-grants.env"), inputs.keys)
        assertEquals(inputs, GuestDatabaseInputs.forSelection(selected.reversed()))
        assertEquals(emptyMap(), GuestDatabaseInputs.forSelection(listOf(fragment("v3/planka/r2"))))
        assertEquals(mapOf("mariadb-bootstrap.env" to "MARIADB_ROOT_PASSWORD={{p0:hex:mariadb-root}}\n"),
            GuestDatabaseInputs.forSelection(listOf(fragment("v3/mariadb/r1"))))

        val bootstrap = env(inputs.getValue("mariadb-bootstrap.env"))
        assertEquals("{{p0:hex:mariadb-root}}", bootstrap.getValue("MARIADB_ROOT_PASSWORD"))
        assertEquals(mapOf("MARIADB_HEALTH_PASSWORD" to "{{p0:hex:mariadb-health}}"),
            env(inputs.getValue("mariadb-health.env")))
        assertEquals(env(inputs.getValue("mariadb-health.env")).getValue("MARIADB_HEALTH_PASSWORD"),
            bootstrap.getValue("MARIADB_HEALTH_PASSWORD"))
        for ((app, prefix) in listOf("seafile" to "SEAFILE", "bookstack" to "BOOKSTACK", "erp" to "ERP")) {
            val grants = env(inputs.getValue("mariadb-$app-grants.env"))
            assertEquals("{{p0:hex:mariadb-$app-migration}}", grants.getValue("${prefix}_MIGRATION_PASSWORD"))
            assertEquals("{{p0:hex:mariadb-$app}}", grants.getValue("${prefix}_RUNTIME_PASSWORD"))
            if (app == "erp") assertEquals("{{p0:hex:mariadb-erp-cutover}}", grants.getValue("ERP_CUTOVER_PASSWORD"))
        }
    }

    @Test fun `Forgejo admin migration and daemon share only the intended slots`() {
        val selected = listOf(fragment("v2/postgres/r1"), fragment("v2/forgejo/r5"))
        val inputs = GuestDatabaseInputs.forSelection(selected)
        val admin = env(inputs.getValue("forgejo-db-admin.env"))
        assertEquals("postgres", admin.getValue("PGDATABASE"))
        assertEquals("postgres", admin.getValue("PGUSER"))
        assertEquals("{{p0:hex:postgres-admin}}", admin.getValue("PGPASSWORD"))
        assertEquals(admin.getValue("PGPASSWORD"), env(inputs.getValue("postgres-bootstrap.env")).getValue("POSTGRES_PASSWORD"))
        assertNotEquals(admin.getValue("FORGEJO_MIGRATION_PASSWORD"), admin.getValue("FORGEJO_RUNTIME_PASSWORD"))
        for ((mode, principal) in listOf("migration" to "forgejo_migrate", "runtime" to "forgejo")) {
            val pg = env(inputs.getValue("forgejo-$mode.env"))
            val ini = inputs.getValue("forgejo-$mode.ini")
            assertEquals("forgejo", pg.getValue("PGDATABASE"))
            assertEquals(principal, pg.getValue("PGUSER"))
            assertEquals("verify-full", pg.getValue("PGSSLMODE"))
            assertEquals("/run/secrets/postgres-ca.pem", pg.getValue("PGSSLROOTCERT"))
            assertEquals(admin.getValue("FORGEJO_${mode.uppercase()}_PASSWORD"), pg.getValue("PGPASSWORD"))
            assertTrue("USER = $principal\nPASSWD = ${pg.getValue("PGPASSWORD")}\nSSL_MODE = verify-full\n" in ini)
            assertTrue("ROOT_URL = https://forgejo.p0.home.arpa/\n" in ini)
            assertTrue("SECRET_KEY = {{p0:hex:forgejo-secret-key}}\n" in ini)
            assertTrue("INTERNAL_TOKEN = {{p0:hex:forgejo-internal-token}}\n" in ini)
            assertTrue("JWT_SECRET = {{p0:b64url:forgejo-jwt}}\n" in ini)
            assertTrue("DISABLE_REGISTRATION = true\n" in ini)
            assertTrue("DEFAULT_ACTIONS_URL = self\n" in ini) // r5, not the r4 recipe
            assertFalse("datamancy.net" in ini)
        }
    }

    @Test fun `HBA matches reviewed order and selection without accepting new pairs`() {
        val postgres = fragment("v2/postgres/r1")
        val apps = listOf("v2/forgejo/r5", "v3/planka/r2", "v3/keycloak/r3", "v3/firefly-iii/r5", "v3/synapse/r1",
            "v3/matrix-authentication-service/r3", "v3/mastodon/r5", "v3/sogo/r2").map(::fragment)
        val baseline = "local all postgres trust\nlocal all all reject\n" +
            "hostnossl all all 0.0.0.0/0 reject\nhostnossl all all ::/0 reject\n" +
            "hostssl all postgres 0.0.0.0/0 scram-sha-256\nhostssl all postgres ::/0 scram-sha-256\n"
        fun rules(vararg pairs: String) = pairs.joinToString("") { pair ->
            "hostssl $pair 0.0.0.0/0 scram-sha-256\nhostssl $pair ::/0 scram-sha-256\n"
        }
        fun hba(vararg fragments: GraphFragment) =
            GuestDatabaseInputs.forSelection(listOf(postgres) + fragments).getValue("postgres-hba.conf")
        assertEquals(baseline + rules("forgejo forgejo,forgejo_migrate", "planka planka,planka_migrate",
            "keycloak keycloak,keycloak_migrate", "firefly firefly_runtime,firefly_migration", "synapse synapse",
            "mas mas", "mastodon mastodon_runtime,mastodon_migration", "sogo sogo"), hba(*apps.reversed().toTypedArray()))
        assertEquals(baseline, hba())
        val planka = apps[1]
        val newRole = planka.restore.databaseAccess.single().copy(principal = "unexpected")
        val narrowed = planka.copy(install = planka.install.copy(databaseAccess = listOf(newRole)))
        assertEquals(baseline + rules("planka planka"), hba(narrowed))
    }
}

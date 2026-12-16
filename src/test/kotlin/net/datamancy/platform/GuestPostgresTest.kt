package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.*
import kotlinx.serialization.json.*

class GuestPostgresTest {
    private fun load(ref: String) = requireNotNull(javaClass.getResourceAsStream("/fragments/$ref/fragment.yaml"))
        .use { GraphFragment.lint(it.readAllBytes()) }

    private fun compose(full: Boolean): Pair<List<GraphFragment>, Map<String, String>> {
        val roots = if (!full) GuestAuthGraph.workplaceRoots else Json.parseToJsonElement(
            Files.readString(Path.of("release/p0-canonical-full.json"))).jsonObject.getValue("fragments").jsonArray.map { it.jsonPrimitive.content }
        val auth = requireNotNull(GuestAuthGraph.resolve(2, "sso", roots, full, null, !full, ::load))
        val fs = auth.definitions.values.filterNot { it.product == "kopia" }.map {
            GuestPostgres.project(GuestPortalWiring.project(GuestFireflyImporterWiring.project(GuestErpWiring.project(it))), !full)
        }
        val wired = GuestIngressWiring.project(GuestOwnerMail.wire(GuestSocialSiteInputs.wire(GuestMasPeer.wire(fs))), auth)
        val attachments = CanonicalGuestCompiler.validateClosure(wired)
        val outputs = GuestSiteRender.plan(wired, auth = auth, fullStack = full, choreRoster = true,
            grafanaRoster = true, homeRoster = true, mediaRoster = true, socialRoster = true, boardRoster = true,
            erpRoster = full, searchRoster = true, financeRoster = true, localMail = !full).associate { it.name to it.text }
        val valkey = outputs.getValue("valkey.conf").lines()
        for (policy in listOf("appendonly yes", "appendfsync always", "no-appendfsync-on-rewrite no", "aof-load-truncated no")) {
            assertEquals(listOf(policy), valkey.filter { it.substringBefore(' ') == policy.substringBefore(' ') })
        }
        val hba = outputs.getValue("postgres-hba.conf")
        assertContains(hba, "hostnossl all all 0.0.0.0/0 reject")
        for (f in wired.filter(GuestPostgres::enabled)) {
            val app = f.install.databaseAccess.first()
            val db = app.database
            assertContains(hba, "hostssl $db $db 0.0.0.0/0 scram-sha-256")
            assertContains(attachments.getValue("postgres"), app.network)
            assertEquals(listOf(f.product), wired.filter { app.network in it.networks }.map { it.product })
            assertEquals(listOf("postgres"), f.install.dependencies["$db-db-init"])
            assertFalse("$db-db-init" in f.restore.processes)
            assertTrue(f.processes.filter { "db-admin" in it.networks }.all { it.id == "$db-db-init" && it.oneShot })
            val setup = outputs.getValue("$db-db-setup.sql")
            assertContains(setup, "REVOKE ALL ON DATABASE $db FROM PUBLIC")
            assertFalse("IF NOT EXISTS" in setup)
            assertContains(outputs.getValue("$db-db-admin.env"), "PGSSLMODE=verify-full")
            assertEquals(setOf(app.network), f.install.databaseAccess.map { it.network }.toSet())
            for (access in f.install.databaseAccess) {
                val p = f.processes.single { it.id == access.consumer }
                assertEquals(p.environmentFile, access.credentialFile)
                val env = outputs.getValue(access.credentialFile)
                assertContains(env, "{{p0:hex:postgres-$db}}")
                assertFalse("postgres-admin" in env)
                assertTrue(p.files.any { it.file == "postgres-ca.pem" })
                if (db == "recorder") assertEquals(listOf("-IB", "/run/secrets/recovery-guard.py"), p.command)
                if (!p.oneShot) assertContains(f.restore.dependencies.getValue(p.id), "postgres")
            }
        }
        return wired to outputs
    }

    @Test fun schemaOneCommissioningCounts() {
        val refs = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json"))).jsonObject
        assertEquals(1, refs.getValue("schemaVersion").jsonPrimitive.int)
        val fragments = refs.getValue("fragments").jsonArray.map { load(it.jsonPrimitive.content) }
            .filterNot { it.product == "kopia" }.map {
                GuestPostgres.project(GuestPortalWiring.project(GuestFireflyImporterWiring.project(GuestErpWiring.project(it))))
            }
        val fs = GuestIngressWiring.project(GuestOwnerMail.wire(GuestSocialSiteInputs.wire(fragments)))
        CanonicalGuestCompiler.validateClosure(fs)
        assertEquals(118, fs.sumOf { it.install.processes.size })
        assertEquals(59, fs.sumOf { f -> f.processes.count { it.oneShot && it.id in f.install.processes } })
        assertEquals(7, fs.count(GuestPostgres::enabled))
        val files = GuestSiteRender.plan(fs).associate { it.name to it.text }
        assertContains(files.getValue("recorder-db.env"), "P0_HOME_OWNER=native\n")
    }

    @Test fun freshFull() {
        val (fs, files) = compose(true)
        assertEquals(119, fs.sumOf { it.install.processes.size })
        assertEquals(57, fs.sumOf { f -> f.processes.count { it.oneShot && it.id in f.install.processes } })
        assertEquals(GuestPostgres.audit.map { it.first }.toSet(), fs.filter(GuestPostgres::enabled).map { it.product }.toSet())
        assertContains(files.getValue("grafana-oidc.env"), "GF_DATABASE_SSL_MODE=verify-full")
        assertContains(files.getValue("crowdsec-crowdsec.yaml"), "sslmode: verify-full")
        assertContains(files.getValue("searxng-settings.yml"), "engine: p0_corpus")
        assertFalse("GRANT CREATE" in files.getValue("corpus-db-setup.sql"))
        assertContains(files.getValue("homeassistant-configuration.yaml"), "db_url: !env_var P0_RECORDER_URL")
        assertContains(files.getValue("recorder-db.env"), "P0_HOME_OWNER=${GuestIdentitySiteInputs.OWNER_SUBJECT}\n")
        val guard = GuestReleaseInputs.forFragment("v3/homeassistant/r1", fs.single { it.product == "homeassistant" })
            .getValue("homeassistant-recovery-guard.py")
        assertContains(guard, "psycopg2.connect(")
        assertContains(guard, "default_transaction_read_only=on")
        assertFalse("sqlite" in guard.lowercase())
        assertContains(files.getValue("jupyterhub-hub-config.py"), "P0_HUB_DB_URL")
        assertFalse(files.values.any { "sqlite" in it.lowercase() }, files.filterValues { "sqlite" in it.lowercase() }.keys.toString())
    }

    @Test fun operatorCorpusRetainsOnlySchemaAndReadAccess() {
        val lab = compose(true).second.getValue("corpus-db-setup.sql")
        assertEquals("717c60d4660f02699b9387542c26fe53af63870a97e2ef6d25f47c257671696d",
            ReleaseLocks.sha256(lab.toByteArray()))
        val owner = GuestPostgres.operatorCorpus(lab)
        assertEquals(lab.substringBefore("INSERT INTO") + "GRANT SELECT ON documents TO corpus;\n", owner)
        assertContains(owner, "CREATE TABLE documents")
        assertContains(owner, "GENERATED ALWAYS AS")
        assertFailsWith<IllegalArgumentException> { GuestPostgres.operatorCorpus(owner) }
        assertFailsWith<IllegalArgumentException> { GuestPostgres.operatorCorpus(lab + "GRANT CREATE ON SCHEMA public TO corpus;\n") }
    }

    @Test fun nativeAndWebOnly() {
        val (fs, files) = compose(false)
        assertEquals(setOf("donetick", "homeassistant", "grafana", "jupyterhub"), fs.filter(GuestPostgres::enabled).map { it.product }.toSet())
        assertContains(files.getValue("grafana-runtime.env"), "GF_DATABASE_TYPE=postgres")
        assertContains(files.getValue("donetick-selfhosted.yaml"), "type: postgres")
        assertContains(files.getValue("donetick-actor-enroll.yaml"), "type: postgres")
        assertFalse("postgres-corpus" in files.values.joinToString())
    }

    @Test fun directResolvesDatabaseWithoutIssuer() {
        for (ref in listOf("v3/homeassistant/r1", "v3/grafana/r3", "v3/jupyterhub/r1", "v3/donetick/r3", "v3/crowdsec/r1")) {
            val auth = requireNotNull(GuestAuthGraph.resolve(2, "direct", listOf(ref), ::load))
            assertContains(auth.definitions.keys, "v2/postgres/r1")
            assertFalse("v3/keycloak/r3" in auth.definitions)
            val projected = GuestPostgres.project(auth.definitions.getValue(ref))
            assertFailsWith<IllegalArgumentException> { GuestPostgres.project(projected) }
        }
    }
}

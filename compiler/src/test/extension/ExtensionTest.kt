package net.datamancy.platform

import java.nio.file.Files
import kotlin.io.path.*
import kotlin.test.*
import kotlinx.serialization.json.*

/** Loaded only by check.sh, alongside the isolated registration. No actual client or image runs. */
class ExtensionTest {
    private val selection = """{"schemaVersion":2,"authMode":"sso","fragments":["v3/daybook/r1"]}"""

    @Test fun newGuestCompilesThroughThePublicEntryPoint() {
        val root = Files.createTempDirectory("extension-bundle")
        try {
            val fixture = GuestBundleTest()
            val archives = Files.createDirectory(root.resolve("oci"))
            fixture.fixtures(archives, setOf("daybook"))
            val bundle = root.resolve("out")
            val request = root.resolve("selection.json").also { it.writeText(selection) }
            CanonicalGuestCompiler.compile(request, archives, bundle, fixture.inspector)
            fun check(script: String, refusal: String? = null) {
                val process = ProcessBuilder("python3", "-IB", script, bundle.toString()).redirectErrorStream(true).start()
                val output = process.inputStream.bufferedReader().use { it.readText() }
                if (refusal == null) assertEquals(0, process.waitFor(), output) else {
                    assertEquals(1, process.waitFor(), output)
                    assertEquals("ValueError: $refusal", output.trimEnd().lineSequence().last())
                }
            }
            check("image/check-input-bindings.py")
            check("image/check-payload.py")
            check("image/check-databases.py")
            val unit = bundle.resolve("units/p0v3-vm-daybook.container")
            val app = unit.readText()
            for (expected in listOf("daybook-state", "daybook-init.service", "daybook-db-init.service", "daybook-pg", "daybook-db.env", "/ready"))
                assertContains(app, expected)
            assertFalse("db-admin" in app)
            val site = bundle.resolve("site-templates")
            assertContains(site.resolve("daybook-db.env").readText(), "PGSSLMODE=verify-full")
            val caddy = Json.parseToJsonElement(site.resolve("caddy.json").readText()).jsonObject
            val apps = caddy.getValue("apps").jsonObject
            val routes = apps.getValue("http").jsonObject.getValue("servers").jsonObject.getValue("srv0").jsonObject.getValue("routes").jsonArray
            val host = "app-daybook.p0.home.arpa"
            val entry = routes.single { host in it.jsonObject["match"].toString() }.toString()
            assertContains(apps.getValue("tls").toString(), host)
            for (expected in listOf("auth-gateway:4180", "daybook:8080", "Remote-Groups", "X-Webservices-SSO-Subject", "operators", "403"))
                assertContains(entry, expected)
            assertFalse("prometheus:9090" in entry)
            assertContains(routes.last().toString(), "404")
            unit.appendText("EnvironmentFile=/var/lib/p0/inputs/daybook-db-admin.env\n")
            check("image/check-databases.py", "unreviewed database binding: daybook")
            unit.writeText(app)
            site.resolve("daybook-db-setup.sql").appendText("GRANT ALL ON DATABASE daybook TO PUBLIC;\n")
            check("image/check-databases.py", "unreviewed database binding: daybook-db-setup.sql")
        } finally { root.toFile().deleteRecursively() }
    }

    @Test fun aRegistrationIsNotAReleaseOrAnArbitraryBackendGrant() {
        val plan = GuestPlanning.resolve(selection)
        val auth = requireNotNull(plan.auth)
        val gate = auth.gates.single()
        assertFailsWith<IllegalArgumentException> { GuestPlanning.resolve(selection.replace("sso", "direct")) }
        val elevated = selection.dropLast(1) + """, "imageFileCapabilities":{"daybook":["NET_ADMIN"]}}"""
        val denied = assertFailsWith<IllegalArgumentException> { GuestPlanning.resolve(elevated) }
        assertEquals("Capabilities belong to the resolved module", denied.message)
        assertFailsWith<IllegalArgumentException> { gate.copy(route = gate.route.copy(process = "keycloak")).verify(plan.boot, auth) }
        assertFailsWith<IllegalArgumentException> { gate.copy(route = gate.route.copy(host = "auth.datamancy.net")).verify(plan.boot, auth) }
        val app = plan.boot.single { it.product == "daybook" }
        val expanded = app.copy(processes = app.processes.map { if (it.id == "daybook-init")
            it.copy(networks = it.networks + "daybook-web") else it })
        assertFailsWith<IllegalArgumentException> { gate.verify(plan.boot - app + expanded, auth) }
        val proxy = plan.boot.single { it.product == "caddy" }
        assertFailsWith<IllegalArgumentException> { GuestNetworks.validateClosure(plan.boot - proxy + proxy.copy(existingEndpoints = emptySet())) }
        val full = Path("release/p0-canonical-full.json").readText()
        assertFalse(GuestPlanning.resolve(full).loaded.any { it.fragment.product == "daybook" })
    }
}

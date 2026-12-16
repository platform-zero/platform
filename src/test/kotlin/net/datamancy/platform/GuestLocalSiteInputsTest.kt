package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class GuestLocalSiteInputsTest {
    private fun selected() = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json")))
        .jsonObject.getValue("fragments").jsonArray.map { it.jsonPrimitive.content }.associateWith { ref ->
            GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/$ref/fragment.yaml")))
        }

    @Test fun `full selection emits deterministic owned templates without release overlap or embedded actors`() {
        val selected = selected()
        val fragments = selected.values.toList()
        val outputs = GuestLocalSiteInputs.forSelection(fragments)
        assertEquals(outputs, GuestLocalSiteInputs.forSelection(fragments.reversed()))
        assertEquals(setOf(
            "homeassistant-homeassistant.env", "homeassistant-configuration.yaml",
            "jellyfin-jellyfin.env", "jellyfin-system.xml",
            "donetick-runtime.env", "donetick-selfhosted.yaml", "donetick-actor-enroll.env",
            "donetick-actor-enroll.yaml", "donetick-owner-signup.json", "donetick-outsider-signup.json",
            "donetick-app-nonmember-signup.json",
            "opensearch-admin.env", "opensearch-opensearch.yml", "opensearch-security.yml",
            "opensearch-roles.yml", "opensearch-roles-mapping.yml", "opensearch-internal-users.yml",
            "planka-db-admin.env", "planka-runtime.env", "planka-migration.env", "planka-enrollment.env",
            "fixture-terms.md", "qbittorrent-qbittorrent.conf"), outputs.keys)
        val release = selected.flatMap { (ref, graph) ->
            GuestReleaseInputs.forFragment(ref, graph).keys + GuestReleaseInputs.privateEnvironmentTemplates(ref).keys
        }
        assertTrue(outputs.keys.intersect(release.toSet()).isEmpty())
        assertTrue(outputs.keys.none { it.endsWith(".pem") })
        assertTrue(outputs.values.none { "P0V3_FIXTURE_PASSWORD" in it || "datamancy.net" in it })
        assertEquals(emptyMap(), GuestLocalSiteInputs.forSelection(emptyList()))
    }

    @Test fun `native config retains private origins and fail closed service policies`() {
        val outputs = GuestLocalSiteInputs.forSelection(selected().values.toList())
        assertEquals("HOME=/config\n", outputs["homeassistant-homeassistant.env"])
        val home = outputs.getValue("homeassistant-configuration.yaml")
        assertContains(home, "frontend:\npersistent_notification:\n")
        assertFalse("private_probe" in home)
        assertContains(outputs.getValue("jellyfin-system.xml"), "<IsStartupWizardCompleted>false</IsStartupWizardCompleted>")

        val signingKey = "42".repeat(32) // Test vector, not emitted.
        val native = DonetickRuntime.canonicalInputs { signingKey }.getValue("selfhosted.yaml")
        val donetick = outputs.getValue("donetick-selfhosted.yaml")
        assertContains(donetick, "database:\n  type: postgres\n")
        assertEquals(native.replace("donetick.datamancy.net", "donetick.p0.home.arpa").replace("type: sqlite", "type: postgres"),
            donetick.replace("{{p0:hex:donetick-jwt}}", signingKey))
        assertContains(donetick, "is_user_creation_disabled: true")
        assertEquals(donetick.replace("is_user_creation_disabled: true", "is_user_creation_disabled: false"),
            outputs["donetick-actor-enroll.yaml"])

        assertContains(outputs.getValue("opensearch-opensearch.yml"), "clientauth_mode: REQUIRE")
        assertContains(outputs.getValue("opensearch-security.yml"), "anonymous_auth_enabled: false")
        assertContains(outputs.getValue("opensearch-roles.yml"), "allowed_actions: ['read']")
        assertContains(outputs.getValue("opensearch-roles-mapping.yml"), "users: ['p0v3-caddy-reader']")
    }

    @Test fun `CHORE1 adds only the exact Android WebView origin on the serving app`() {
        val fragments = listOf(selected().getValue("v3/donetick/r3"))
        val base = GuestLocalSiteInputs.forSelection(fragments)
        val chore = GuestLocalSiteInputs.forSelection(fragments, choreRoster = true)
        val name = "donetick-selfhosted.yaml"
        val origins = "cors_allow_origins: ['https://donetick.p0.home.arpa'"
        assertContains(base.getValue(name), "$origins]")
        assertEquals(base + (name to base.getValue(name).replace("$origins]", "$origins, 'https://localhost']")), chore)
    }

    @Test fun `DoneTick commissions exactly one owner and does not replay the isolated signup`() {
        val graph = selected().getValue("v3/donetick/r3")
        val outputs = GuestLocalSiteInputs.forSelection(listOf(graph))
        val signup = Json.parseToJsonElement(outputs.getValue("donetick-owner-signup.json")).jsonObject
        assertEquals(mapOf("username" to "{{p0:policy:owner-login}}", "email" to "{{p0:policy:owner-email}}",
            "displayName" to "{{p0:policy:owner-login}}", "password" to "{{p0:hex:donetick-owner}}"),
            signup.mapValues { (_, value) -> value.jsonPrimitive.content })
        assertEquals("[]\n", outputs["donetick-outsider-signup.json"])
        assertEquals("[]\n", outputs["donetick-app-nonmember-signup.json"])
        assertEquals(outputs["donetick-runtime.env"] + "P0V3_GENERATION=q-{{p0:hex12:site-generation}}\n",
            outputs["donetick-actor-enroll.env"])
        assertEquals(listOf("donetick-enroll"), graph.processes.single { it.id == "donetick-actors-init" }.networks)
        val script = DonetickRuntime.guestActorEnrollmentSource()
        assertTrue(script.indexOf(".site-owner-enrollment-attempted") in 0 until script.indexOf("/donetick >/dev/null"))
        assertContains(script, "set -- \"\$owner\""); assertContains(script, "--post-file=\"\$actor\"")
        assertContains(script, "off) test \"\$(busybox cat \"\$peer\")\" = '[]' || fail")
        assertContains(script, "stage=ready"); assertContains(script, "busybox seq 300")
        assertContains(script, "post /dev/null auth/")
        assertContains(script, "post - auth/login")
        assertFalse("--post-data" in script || "completed" in script || "{{p0:" in script)
    }

    @Test fun `Planka scopes Postgres roles and seeds only the commissioned admin without consent`() {
        val planka = selected().getValue("v3/planka/r2")
        val outputs = GuestLocalSiteInputs.forSelection(listOf(planka))
        val admin = outputs.getValue("planka-db-admin.env")
        assertContains(admin, "PGPASSWORD={{p0:hex:postgres-admin}}\n")
        assertContains(admin, "PGSSLMODE=verify-full\n")
        val marker = Regex("\\{\\{p0:hex:[a-z][a-z0-9]*(?:-[a-z0-9]+)*}}")
        assertEquals(3, marker.findAll(admin).map { it.value }.toSet().size)
        val application = listOf("migration" to "planka_migrate", "runtime" to "planka")
        for ((kind, role) in application) {
            val text = outputs.getValue("planka-$kind.env")
            assertContains(admin, "={{p0:hex:planka-$kind}}\n")
            assertContains(text, "SECRET_KEY={{p0:hex:planka-secret-key}}\n")
            assertContains(text, "BASE_URL=https://planka.p0.home.arpa\n")
            assertContains(text, "postgresql://$role:{{p0:hex:planka-$kind}}@postgres:5432/planka?sslmode=verify-full")
            assertFalse("postgres-admin" in text)
            if (kind == "migration") {
                assertContains(text, "DEFAULT_ADMIN_EMAIL={{p0:policy:owner-email}}\n")
                assertContains(text, "DEFAULT_ADMIN_NAME={{p0:policy:owner-login}}\n")
                assertContains(text, "DEFAULT_ADMIN_PASSWORD={{p0:hex:planka-owner}}\n")
                assertFalse("DEFAULT_ADMIN_USERNAME" in text)
            } else assertFalse("DEFAULT_ADMIN_" in text || "planka-owner" in text)
        }
        assertEquals("{{p0:policy:planka-terms}}", outputs["fixture-terms.md"])
        assertEquals("PLANKA_OWNER_EMAIL={{p0:policy:owner-email}}\nPLANKA_OWNER_PASSWORD={{p0:hex:planka-owner}}\n",
            outputs["planka-enrollment.env"])
        val script = PlankaRuntime.guestEnrollmentSource()
        assertContains(script, "request('GET', '/api/terms', null)")
        assertContains(script, "request('POST', '/api/access-tokens', { emailOrUsername: email, password })")
        assertContains(script, "pending.step !== 'accept-terms'")
        assertFalse("/api/access-tokens/accept-terms" in script || "/api/users" in script || "{{p0:" in script)
        assertFailsWith<IllegalArgumentException> {
            GuestLocalSiteInputs.forSelection(listOf(planka.copy(restore = planka.restore.copy(databaseAccess = emptyList()))))
        }
    }

    @Test fun `qBittorrent requires explicit legal policy and keeps native auth behind private hosts`() {
        val selection = selected()
        val graph = selection.getValue("v3/qbittorrent/r1")
        val outputs = GuestLocalSiteInputs.forSelection(listOf(graph))
        val config = outputs.getValue("qbittorrent-qbittorrent.conf")
        assertEquals(setOf("qbittorrent-qbittorrent.conf"), outputs.keys)
        for (line in listOf("Accepted={{p0:policy:qbt-legal}}", "WebUI\\Username={{p0:policy:owner-login}}",
            "WebUI\\Password_PBKDF2=\"{{p0:qbt-pbkdf:qbt-native}}\"", "WebUI\\LocalHostAuth=true",
            "WebUI\\AuthSubnetWhitelistEnabled=false", "WebUI\\CSRFProtection=true",
            "WebUI\\HostHeaderValidation=true", "WebUI\\ClickjackingProtection=true",
            "WebUI\\ServerDomains=\"qbittorrent;qbittorrent.p0.home.arpa;qbittorrent-native.p0.home.arpa\"",
            "Session\\DHTEnabled=false", "Session\\PeXEnabled=false", "Session\\LSDEnabled=false", "Connection\\UPnP=false")) {
            assertContains(config.lines(), line)
        }
        assertFalse("Accepted=true" in config || "P0V3_QBIT_PASSWORD" in config || "p0v3-fixture" in config)

        val caddy = Json.parseToJsonElement(GuestIngressInputs.forSelection(selection.values.toList())
            .getValue("caddy.json")).jsonObject
        val server = caddy.getValue("apps").jsonObject.getValue("http").jsonObject
            .getValue("servers").jsonObject.values.single().jsonObject
        val nativeRoute = server.getValue("routes").jsonArray.map { it.jsonObject }.single {
            it["match"]?.jsonArray?.single()?.jsonObject?.get("host")?.jsonArray?.single()
                ?.jsonPrimitive?.content == "qbittorrent-native.p0.home.arpa"
        }
        val api = nativeRoute.getValue("handle").jsonArray.single().jsonObject
            .getValue("routes").jsonArray.first().jsonObject
        assertEquals("/api/v2/*", api.getValue("match").jsonArray.single().jsonObject
            .getValue("path").jsonArray.single().jsonPrimitive.content)
        val handlers = api.getValue("handle").jsonArray.map { it.jsonObject }
        assertEquals(listOf("headers", "authentication", "reverse_proxy"),
            handlers.map { it.getValue("handler").jsonPrimitive.content })
        val edgeAccount = handlers[1].getValue("providers").jsonObject.getValue("http_basic").jsonObject
            .getValue("accounts").jsonArray.single().jsonObject
        assertEquals("{{p0:bcrypt:qbt-native}}", edgeAccount.getValue("password").jsonPrimitive.content)
        assertEquals(listOf("Authorization"), handlers[2].getValue("headers").jsonObject
            .getValue("request").jsonObject.getValue("delete").jsonArray.map { it.jsonPrimitive.content })
    }

    @Test fun `dispatch requires the audited revision and fragment ownership`() {
        val jellyfin = selected().getValue("v3/jellyfin/r1")
        assertTrue(GuestLocalSiteInputs.forSelection(listOf(jellyfin.copy(revision = 2))).isEmpty())
        assertFailsWith<IllegalArgumentException> { GuestLocalSiteInputs.forSelection(listOf(jellyfin, jellyfin)) }
        assertFailsWith<IllegalArgumentException> {
            GuestLocalSiteInputs.forSelection(listOf(jellyfin.copy(inputs = emptyList())))
        }
    }
}

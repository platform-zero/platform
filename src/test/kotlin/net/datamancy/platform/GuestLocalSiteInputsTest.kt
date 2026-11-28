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

    @Test fun `full selection emits deterministic owned templates without release overlap or enrollment claims`() {
        val selected = selected()
        val fragments = selected.values.toList()
        val outputs = GuestLocalSiteInputs.forSelection(fragments)
        assertEquals(outputs, GuestLocalSiteInputs.forSelection(fragments.reversed()))
        assertEquals(setOf(
            "homeassistant-homeassistant.env", "homeassistant-configuration.yaml",
            "jellyfin-jellyfin.env", "jellyfin-system.xml",
            "donetick-runtime.env", "donetick-selfhosted.yaml", "donetick-actor-enroll.sh",
            "opensearch-admin.env", "opensearch-opensearch.yml", "opensearch-security.yml",
            "opensearch-roles.yml", "opensearch-roles-mapping.yml", "opensearch-internal-users.yml",
            "planka-db-admin.env", "planka-runtime.env", "planka-migration.env"), outputs.keys)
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
        assertEquals(native.replace("donetick.datamancy.net", "donetick.p0.home.arpa"),
            donetick.replace("{{p0:hex:donetick-jwt}}", signingKey))
        assertContains(donetick, "is_user_creation_disabled: true")
        assertEquals(DonetickRuntime.nativeActorEnrollmentSource(), outputs["donetick-actor-enroll.sh"])

        assertContains(outputs.getValue("opensearch-opensearch.yml"), "clientauth_mode: REQUIRE")
        assertContains(outputs.getValue("opensearch-security.yml"), "anonymous_auth_enabled: false")
        assertContains(outputs.getValue("opensearch-roles.yml"), "allowed_actions: ['read']")
        assertContains(outputs.getValue("opensearch-roles-mapping.yml"), "users: ['p0v3-caddy-reader']")
    }

    @Test fun `Planka shares only the scoped Postgres slots and never supplies a native admin`() {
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
            assertFalse("DEFAULT_ADMIN_" in text || "postgres-admin" in text)
        }
        assertFailsWith<IllegalArgumentException> {
            GuestLocalSiteInputs.forSelection(listOf(planka.copy(restore = planka.restore.copy(databaseAccess = emptyList()))))
        }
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

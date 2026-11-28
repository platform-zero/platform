package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class GuestIdentitySiteInputsTest {
    private fun selection() = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json")))
        .jsonObject.getValue("fragments").jsonArray.associate { entry ->
            val ref = entry.jsonPrimitive.content
            ref to GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/$ref/fragment.yaml")))
        }

    @Test fun `canonical selection emits only unsourced private identity and portal inputs`() {
        val selected = selection()
        assertEquals(42, selected.size)
        val fragments = selected.values.toList()
        val templates = GuestIdentitySiteInputs.forSelection(fragments)
        assertEquals(templates, GuestIdentitySiteInputs.forSelection(fragments.reversed()))
        assertEquals(setOf("identity-db-admin.env", "identity-migration.env", "identity-runtime.env",
            "identity-realm.json", "portal-services.yaml", "portal.env"), templates.keys)
        val sourced = selected.flatMap { (ref, fragment) ->
            GuestReleaseInputs.forFragment(ref, fragment).keys + GuestReleaseInputs.privateEnvironmentTemplates(ref).keys
        } + CanonicalGuestPki.plan(selected).outputs.map { it.name }
        assertTrue(templates.keys.intersect(sourced.toSet()).isEmpty())
        assertFalse(templates.values.any { "datamancy.net" in it || "BEGIN PRIVATE KEY" in it })
        assertEquals(setOf(FragmentInputPurpose.BOOTSTRAP, FragmentInputPurpose.RUNTIME),
            fragments.flatMap { it.inputs }.filter { it.name in templates }.map { it.purpose }.toSet())
        assertContains(templates.getValue("portal.env"), "HOMEPAGE_ALLOWED_HOSTS=portal.p0.home.arpa,p0.home.arpa,portal:3000\n")
        val links = Regex("href: (https://[^/]+/)").findAll(templates.getValue("portal-services.yaml"))
            .map { it.groupValues[1] }.toList()
        assertEquals(links.distinct().sorted(), links)
        assertContains(links, "https://portal.p0.home.arpa/")
        assertContains(links, "https://auth.p0.home.arpa/")
        assertFalse(links.any { "-native." in it || "keycloak-auth." in it })
    }

    @Test fun `realm binds only selected browser clients without people or delegated administration`() {
        val fragments = selection().values.toList()
        val templates = GuestIdentitySiteInputs.forSelection(fragments)
        val core = GuestCoreSiteInputs.forSelection(fragments)
        val federation = GuestFederationSiteInputs.forSelection(fragments)
        val business = GuestBusinessSiteInputs.forSelection(fragments)
        val realm = Json.parseToJsonElement(templates.getValue("identity-realm.json")).jsonObject
        assertEquals(JsonPrimitive("p0v3"), realm["realm"])
        assertEquals(JsonPrimitive("all"), realm["sslRequired"])
        assertEquals(JsonPrimitive(false), realm["registrationAllowed"])
        assertTrue(realm.getValue("users").jsonArray.isEmpty())
        assertFalse("clientScopeMappings" in realm)
        val clients = realm.getValue("clients").jsonArray.map { it.jsonObject }
            .associateBy { it.getValue("clientId").jsonPrimitive.content }
        val redirectAndSlot = mapOf(
            "p0v3-edge" to ("https://keycloak-auth.p0.home.arpa/oauth2/callback" to "oidc-gateway"),
            "matrix-mas" to ("https://matrix-auth.p0.home.arpa/upstream/callback/${MatrixIdentityRuntime.PROVIDER}" to "oidc-mas"),
            "bookstack" to ("https://bookstack.p0.home.arpa/oidc/callback" to "oidc-bookstack"),
            "firefly-sso" to ("https://firefly.p0.home.arpa/oauth2/callback" to "oidc-firefly"),
            "firefly-importer-sso" to ("https://firefly-importer.p0.home.arpa/oauth2/callback" to "oidc-firefly-importer"))
        assertEquals(redirectAndSlot.keys, clients.keys)
        redirectAndSlot.forEach { (id, pair) ->
            val (redirect, slot) = pair
            val client = clients.getValue(id)
            assertEquals(JsonArray(listOf(JsonPrimitive(redirect))), client["redirectUris"])
            assertEquals(JsonPrimitive("{{p0:hex:$slot}}"), client["secret"])
            assertEquals(JsonPrimitive(false), client["serviceAccountsEnabled"])
            assertEquals(JsonPrimitive(false), client["directAccessGrantsEnabled"])
            assertFalse("roles" in client)
            when (id) {
                "p0v3-edge" -> assertContains(core.getValue("auth-gateway.env"), "OAUTH2_PROXY_CLIENT_SECRET={{p0:hex:$slot}}\n")
                "matrix-mas" -> assertContains(federation.getValue("mas.yaml"), "client_secret: '{{p0:hex:$slot}}'")
                "bookstack" -> assertContains(business.getValue("bookstack-runtime.env"), "OIDC_CLIENT_SECRET={{p0:hex:$slot}}\n")
            }
            if (id.startsWith("firefly")) {
                val env = business.getValue("$id.env")
                assertEquals(FreshFinanceSsoSource.guestEnvironment(id), env)
                assertContains(env, "OAUTH2_PROXY_OIDC_ISSUER_URL=https://auth.p0.home.arpa/realms/p0v3\n")
                assertContains(env, "OAUTH2_PROXY_PROVIDER_CA_FILE=/run/secrets/identity-ca.pem\n")
                assertContains(env, "OAUTH2_PROXY_CLIENT_SECRET={{p0:hex:$slot}}\n")
                assertContains(env, "OAUTH2_PROXY_REDIRECT_URL=$redirect\n")
                assertContains(env, "OAUTH2_PROXY_COOKIE_SECRET={{p0:b64url:$slot-cookie}}\n")
            }
        }
    }

    @Test fun `minimal selection has no foreign clients and preserves database privilege separation`() {
        val selected = selection()
        val templates = GuestIdentitySiteInputs.forSelection(listOf(selected.getValue("v2/postgres/r1"),
            selected.getValue("v3/keycloak/r3")))
        assertTrue(GuestIdentitySiteInputs.forSelection(emptyList()).isEmpty())
        assertEquals(4, templates.size)
        assertTrue(Json.parseToJsonElement(templates.getValue("identity-realm.json")).jsonObject
            .getValue("clients").jsonArray.isEmpty())
        val admin = templates.getValue("identity-db-admin.env")
        val migration = templates.getValue("identity-migration.env")
        val runtime = templates.getValue("identity-runtime.env")
        assertContains(admin, "PGPASSWORD={{p0:hex:postgres-admin}}\n")
        assertContains(admin, "PGSSLMODE=verify-full\nPGSSLROOTCERT=/run/secrets/postgres-ca.pem\n")
        assertContains(admin, "KEYCLOAK_MIGRATION_PASSWORD={{p0:hex:keycloak-migration}}\n")
        assertContains(admin, "KEYCLOAK_PASSWORD={{p0:hex:keycloak-runtime}}\n")
        assertContains(migration, "KC_DB_USERNAME=keycloak_migrate\nKC_DB_PASSWORD={{p0:hex:keycloak-migration}}\n")
        assertContains(runtime, "KC_DB_USERNAME=keycloak\nKC_DB_PASSWORD={{p0:hex:keycloak-runtime}}\n")
        assertContains(runtime, "KC_HTTP_ENABLED=false\nKC_HOSTNAME=https://auth.p0.home.arpa\n")
        assertFalse("KC_BOOTSTRAP_ADMIN" in runtime || "keycloak-migration" in runtime)
        assertTrue(listOf(migration, runtime).all { "sslmode=verify-full&sslrootcert=/run/secrets/postgres-ca.pem" in it })
    }
}

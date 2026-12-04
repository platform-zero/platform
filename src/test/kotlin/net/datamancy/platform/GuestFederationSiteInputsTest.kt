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
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class GuestFederationSiteInputsTest {
    private fun selection() = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json")))
        .jsonObject.getValue("fragments").jsonArray.associate { ref ->
            val path = ref.jsonPrimitive.content
            path to GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/$path/fragment.yaml")))
        }

    @Test fun `full selection emits only unresolved federation inputs in both phases`() {
        val selected = selection()
        assertEquals(40, selected.size)
        val fragments = selected.values.toList()
        val inputs = GuestFederationSiteInputs.forSelection(fragments)
        assertEquals(inputs.entries.toList(), GuestFederationSiteInputs.forSelection(fragments.reversed()).entries.toList())
        assertEquals(setOf("element.json", "livekit.yaml", "livekit-turn-template.yaml", "rtc-authorizer.env",
            "mail-bootstrap.env", "mail-bootstrap.py", "mail-generation", "mail-seed.json", "mail-users.json",
            "mas-db-admin.env", "mas.yaml", "sogo-apache.conf", "sogo-db-admin.env", "sogo-setup.sql", "sogo.conf",
            "sogo.env", "synapse-db-admin.env", "synapse-homeserver.yaml", "synapse-runtime.env", "rtc-registration.yaml"),
            inputs.keys)
        val sourced = selected.flatMap { (ref, f) ->
            GuestReleaseInputs.forFragment(ref, f).keys + GuestReleaseInputs.privateEnvironmentTemplates(ref).keys
        }.toSet()
        assertTrue(inputs.keys.intersect(sourced).isEmpty())
        assertTrue(inputs.keys.none { it.endsWith(".pem") })
        val required = fragments.flatMap { it.inputs }.filter { it.name in inputs }
        assertEquals(FragmentInputPurpose.entries.toSet(), required.map { it.purpose }.toSet())
        assertTrue(inputs.keys.all { name -> fragments.any { f -> f.inputs.any { it.name == name && it.owner == f.product } } })
        assertEquals(mapOf("element.json" to inputs.getValue("element.json")),
            GuestFederationSiteInputs.forSelection(fragments.filter { it.product == "element" }))
        val synapseOnly = GuestFederationSiteInputs.forSelection(fragments.filter { it.product == "synapse" })
        assertFalse("matrix_authentication_service:" in synapseOnly.getValue("synapse-homeserver.yaml"))
        assertFalse("matrix_rtc:" in synapseOnly.getValue("synapse-homeserver.yaml"))
        assertTrue(GuestFederationSiteInputs.forSelection(emptyList()).isEmpty())
    }

    @Test fun `database slots and native matrix restrictions agree across producers`() {
        val f = GuestFederationSiteInputs.forSelection(selection().values.toList())
        for (component in listOf("mas", "synapse", "sogo")) {
            val init = f.getValue("$component-db-admin.env")
            assertContains(init, "{{p0:hex:postgres-admin}}")
            assertContains(init, "{{p0:hex:postgres-$component}}")
            assertContains(init, "PGSSLMODE=verify-full")
        }
        val synapse = f.getValue("synapse-homeserver.yaml")
        for (line in listOf("server_name: matrix.p0.home.arpa", "sslmode: verify-full", "enable_registration: false",
                "allow_guest_access: false", "allow_public_rooms_without_auth: false", "allow_public_rooms_over_federation: false",
                "federation_domain_whitelist: []", "{{p0:hex:postgres-synapse}}", "{{p0:hex:matrix-mas-shared}}",
                "https://matrix-rtc.p0.home.arpa/livekit/jwt")) assertContains(synapse, line)
        assertContains(f.getValue("synapse-runtime.env"), "{{p0:hex:postgres-synapse}}")
        val mas = f.getValue("mas.yaml")
        for (line in listOf("issuer: https://auth.p0.home.arpa/realms/p0v3", "client_id: matrix-mas", "{{p0:hex:oidc-mas}}",
                "{{p0:hex:postgres-mas}}", "{{p0:hex:matrix-mas-shared}}", "sslmode=verify-full", "passwords:\n  enabled: false",
                "literals: []", "pkce_method: always", "on_conflict: fail", "key_file: /run/secrets/mas-signing.pem",
                "redirect_uris: ['https://chat.p0.home.arpa/', 'https://chat.p0.home.arpa/?no_universal_links=true']")) assertContains(mas, line)
        val element = Json.parseToJsonElement(f.getValue("element.json")).jsonObject
        val homeserver = element.getValue("default_server_config").jsonObject.getValue("m.homeserver").jsonObject
        assertEquals("https://matrix.p0.home.arpa", homeserver.getValue("base_url").jsonPrimitive.content)
        assertEquals("false", element.getValue("default_federate").jsonPrimitive.content)
        val livekit = f.getValue("livekit.yaml")
        assertContains(livekit, "auto_create: false")
        assertContains(livekit, "use_external_ip: false")
        assertContains(livekit, "includes: [rtcice0]")
        assertContains(synapse, "serve_server_wellknown: true")
        assertContains(livekit, "turn:\n  enabled: false")
        assertEquals(livekit.replace("turn:\n  enabled: false", "turn:\n  enabled: true"),
            f.getValue("livekit-turn-template.yaml"))
        val authorizer = f.getValue("rtc-authorizer.env")
        for (slot in listOf("livekit-api-key", "livekit-api-secret")) {
            assertContains(livekit, "{{p0:hex:$slot}}")
            assertContains(authorizer, "{{p0:hex:$slot}}")
        }
        assertContains(authorizer, "LIVEKIT_FULL_ACCESS_HOMESERVERS=matrix.p0.home.arpa\n")
        assertContains(authorizer, "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt\n")
        assertContains(f.getValue("rtc-registration.yaml"), "urn:matrix:client:io.element.msc4502:rooms:is_joined")
    }

    @Test fun `mail seed binds only worker certificate and key and groupware starts with no directory users`() {
        val f = GuestFederationSiteInputs.forSelection(selection().values.toList())
        val seed = Json.parseToJsonElement(f.getValue("mail-seed.json")).jsonArray.map { it.jsonObject }
        val methods = seed.map { it.getValue("method").jsonPrimitive.content }
        assertFalse(methods.any { it.startsWith("x:Account/") })
        assertContains(methods, "x:NetworkListener/set")
        val certificate = seed.single { it.getValue("method").jsonPrimitive.content == "x:Certificate/set" }
            .getValue("arguments").jsonObject.getValue("create").jsonObject.getValue("certificate").jsonObject
        assertEquals("{{p0:json-pem:mail-cert}}", certificate.getValue("certificate").jsonObject.getValue("value").jsonPrimitive.content)
        assertEquals("{{p0:json-pem:mail-key}}", certificate.getValue("privateKey").jsonObject.getValue("secret").jsonPrimitive.content)
        assertTrue(f.filterKeys { it != "mail-seed.json" }.values.none { "{{p0:json-pem:" in it })
        assertContains(f.getValue("mail-seed.json"), "\"allowRelaying\":{\"else\":\"false\"}")
        assertEquals("{}", f.getValue("mail-users.json"))
        assertContains(f.getValue("mail-bootstrap.py"), "Unexpected private mail principals")
        assertContains(MailRuntime.siteBootstrapScript(), "Site mail initializer requires an empty account directory")
        assertContains(f.getValue("mail-bootstrap.py"), "Fresh dedicated initializer required; no replay")
        assertContains(f.getValue("mail-bootstrap.env"), "STALWART_RECOVERY_ADMIN=admin:{{p0:hex:mail-recovery-admin}}")
        assertEquals("{{p0:hex:mail-generation}}\n", f.getValue("mail-generation"))
        val setup = f.getValue("sogo-setup.sql")
        assertContains(setup, "CREATE TABLE users")
        assertContains(setup, "NOSUPERUSER NOCREATEDB NOCREATEROLE")
        assertFalse("INSERT INTO" in setup || "ALTER ROLE" in setup)
        val sogo = f.getValue("sogo.conf")
        for (line in listOf("SOGoSuperUsernames = ();", "SOGoTrustProxyAuthentication = NO", "SOGoXSRFValidationEnabled = YES",
                "SOGoMailDomain = \"p0.home.arpa\"", "smtps://mail:2465/?tlsVerifyMode=default", "imaps://mail:2993/?tlsVerifyMode=default",
                "{{p0:hex:postgres-sogo}}@postgres:5432")) assertContains(sogo, line)
        assertContains(f.getValue("sogo.env"), "SOGO_DB_PASSWORD={{p0:hex:postgres-sogo}}")
        assertContains(f.getValue("sogo-apache.conf"), "RequestHeader unset x-webobjects-remote-user")
        assertContains(f.getValue("sogo-apache.conf"), "SSLProtocol -all +TLSv1.2 +TLSv1.3")
        val markers = Regex("""\{\{p0:(hex|b64|b64url|uuid|json-pem):[a-z][a-z0-9]*(?:-[a-z0-9]+)*}}""")
        for (text in f.values) {
            assertFalse("{{p0:" in markers.replace(text, ""))
            assertFalse("datamancy.net" in text || "p0v3.example.org" in text)
            assertFalse(Regex("\\b(alice|bob|outsider)\\b").containsMatchIn(text))
        }
    }
}

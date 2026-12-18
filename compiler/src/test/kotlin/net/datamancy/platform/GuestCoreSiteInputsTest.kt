package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class GuestCoreSiteInputsTest {
    private fun selected(profile: String) = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-$profile.json")))
        .jsonObject.getValue("fragments").jsonArray.associate { ref ->
            val path = ref.jsonPrimitive.content
            path to GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/$path/fragment.yaml")))
        }

    @Test fun `core site inputs are deterministic additional owned templates for the selected graph`() {
        val fragments = selected("full")
        val boot = fragments.values.filterNot { it.product == "kopia" }
        val inputs = GuestCoreSiteInputs.forSelection(boot)
        assertEquals(inputs, GuestCoreSiteInputs.forSelection(fragments.values.reversed()))
        assertTrue(inputs.isNotEmpty())
        val release = fragments.flatMap { (ref, f) -> GuestReleaseInputs.forFragment(ref, f).keys +
            GuestReleaseInputs.privateEnvironmentTemplates(ref).keys }.toSet()
        val declared = boot.flatMap { f -> f.inputs.filter { it.owner == f.product } }.map { it.name }.toSet()
        assertTrue(declared.containsAll(inputs.keys))
        assertTrue(inputs.keys.none { it.endsWith(".pem") || it in release })
        assertTrue(inputs.values.none { ".datamancy.net" in it || "-----BEGIN " in it })
        val marker = Regex("\\{\\{p0:(hex|b64|b64url|uuid):([a-z][a-z0-9]*(?:-[a-z0-9]+)*)}}")
        val matches = inputs.values.flatMap { marker.findAll(it).toList() }
        assertEquals(matches.size, inputs.values.sumOf { Regex("\\{\\{p0:").findAll(it).count() })
        assertTrue(matches.groupBy { it.groupValues[2] }.values.all { slot -> slot.map { it.groupValues[1] }.distinct().size == 1 })
    }

    @Test fun `Valkey templates preserve the selected native consumer scopes`() {
        assertTrue(GuestCoreSiteInputs.forSelection(selected("pair").values.toList()).isEmpty())
        val full = selected("full").values.toList()
        val inputs = GuestCoreSiteInputs.forSelection(full)
        val partial = GuestCoreSiteInputs.forSelection(full.filterNot { it.product == "seafile" })
        assertEquals(inputs.getValue("valkey.acl").lineSequence().filterNot { it.startsWith("user seafile ") }.joinToString("\n"),
            partial.getValue("valkey.acl"))
        val gateway = GuestCoreSiteInputs.forSelection(full.filter { it.product in setOf("valkey", "keycloak-auth-gateway") })
        val gatewayAcl = gateway.getValue("valkey.acl")
        assertEquals(listOf("default", "health", "auth-gateway"), gatewayAcl.lineSequence()
            .filter { it.isNotEmpty() }.map { it.split(' ')[1] }.toList())
        assertContains(gatewayAcl, ">{{p0:hex:valkey-gateway}} ~_p0v3_edge-*")
        assertContains(gateway.getValue("auth-gateway.env"), "redis://auth-gateway:{{p0:hex:valkey-gateway}}@valkey:6379/2")
        assertContains(inputs.getValue("valkey.conf"), "aclfile /etc/valkey/users.acl\n")
        val acl = inputs.getValue("valkey.acl")
        assertEquals(listOf("default", "health", "seafile", "erpnext", "auth-gateway", "mastodon-bridge"),
            acl.lineSequence().filter { it.isNotEmpty() }.map { it.split(' ')[1] }.toList())
        assertContains(acl, "user default off\nuser health on >{{p0:hex:valkey-health}} -@all +ping\n")
        assertContains(acl, "user erpnext on >{{p0:hex:valkey-erp}} ~p0_erp|*")
        assertContains(acl, "user seafile on >{{p0:hex:valkey-seafile}} ~app:seafile:*")
        assertContains(acl, "user auth-gateway on >{{p0:hex:valkey-gateway}} ~_p0v3_edge-*")
        assertContains(acl, "~p0v3-mastodon-${GuestCoreSiteInputs.MASTODON_GENERATION}:*")
        assertContains(acl, "user mastodon-bridge on >{{p0:hex:valkey-mastodon-back}} ")
        assertFalse("valkey-mastodon-front" in acl)
        assertEquals("VALKEY_HEALTH_PASSWORD={{p0:hex:valkey-health}}\n", inputs["valkey-health.env"])
        assertEquals("{{p0:hex:valkey-mastodon-front}}\n", inputs["mastodon-bridge-frontend.token"])
        assertEquals("{{p0:hex:valkey-mastodon-back}}\n", inputs["mastodon-bridge-backend.token"])
        assertFalse("~*" in acl || "&*" in acl || "+@all" in acl || "nopass" in acl)
    }

    @Test fun `gateway uses the private issuer and confidential client without bypasses`() {
        val fragments = selected("full").values.filter { it.product == "keycloak-auth-gateway" }
        val env = GuestCoreSiteInputs.forSelection(fragments).getValue("auth-gateway.env")
        assertContains(env, "OAUTH2_PROXY_OIDC_ISSUER_URL=https://auth.p0.home.arpa/realms/p0v3\n")
        assertContains(env, "OAUTH2_PROXY_CLIENT_SECRET={{p0:hex:oidc-gateway}}\n")
        assertContains(env, "OAUTH2_PROXY_PROVIDER_CA_FILES=/run/secrets/identity-ca.pem\n")
        assertContains(env, "OAUTH2_PROXY_REDIS_CONNECTION_URL=redis://auth-gateway:{{p0:hex:valkey-gateway}}@valkey:6379/2\n")
        val sample = ByteArray(32) { 0xff.toByte() }
        val unpadded = Base64.getUrlEncoder().withoutPadding().encodeToString(sample)
        assertEquals(43, unpadded.length)
        assertContains(env.replace("{{p0:b64url:oidc-gateway-cookie}}", unpadded), "OAUTH2_PROXY_COOKIE_SECRET=$unpadded\n")
        assertContains(env, "OAUTH2_PROXY_COOKIE_SECURE=true\n")
        assertContains(env, "OAUTH2_PROXY_OIDC_EMAIL_CLAIM=email\n")
        assertContains(env, "OAUTH2_PROXY_SCOPE=openid profile email groups\n")
        assertContains(env, "OAUTH2_PROXY_CODE_CHALLENGE_METHOD=S256\n")
        assertFalse(listOf("USER_ID_CLAIM", "SKIP_AUTH", "INSECURE", "ALLOW_UNVERIFIED_EMAIL").any { it in env })
        val client = CanonicalAuthGatewaySource.guestClient("p0.home.arpa", "{{p0:hex:oidc-gateway}}")
        assertEquals("https://keycloak-auth.p0.home.arpa/oauth2/callback",
            client.getValue("redirectUris").jsonArray.single().jsonPrimitive.content)
        for (flag in listOf("publicClient", "directAccessGrantsEnabled", "serviceAccountsEnabled", "fullScopeAllowed")) {
            assertEquals("false", client.getValue(flag).jsonPrimitive.content)
        }
    }

    @Test fun `closed native configs generate no enrollment results and leave database inputs to their producer`() {
        val inputs = GuestCoreSiteInputs.forSelection(selected("full").values.toList())
        val bao = inputs.getValue("bao.hcl")
        assertEquals(OpenBaoRuntime.serverConfig().replace("ui = false", "ui = true"), bao)
        assertContains(bao, "tls_cert_file = \"/run/secrets/web.pem\"")
        assertFalse("tls_disable" in bao)
        assertFalse("ntfy-config.yml" in inputs)
        val archived = GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/v3/ntfy/r3/fragment.yaml")))
        val ntfy = GuestCoreSiteInputs.forSelection(listOf(archived)).getValue("ntfy-config.yml")
        assertContains(ntfy, "base-url: \"https://ntfy.p0.home.arpa\"")
        assertContains(ntfy, "auth-default-access: deny-all\nenable-signup: false\nenable-login: false\n")
        assertFalse("auth-users:" in ntfy || "auth-tokens:" in ntfy || "auth-access:" in ntfy)
        val search = inputs.getValue("searxng-settings.yml")
        assertContains(search, "base_url: https://websearch.p0.home.arpa/")
        assertContains(search, "public_instance: false")
        assertContains(search, "keep_only: []")
        assertContains(inputs.getValue("searxng-nginx.conf"), "server_name search websearch.p0.home.arpa;")
        assertContains(inputs.getValue("crowdsec-crowdsec.yaml"), "credentials_path: /data/local-api.yaml")
        assertTrue(listOf("searxng-seed.py", "crowdsec-parser.yaml", "crowdsec-scenario.yaml").all { it in inputs })
        assertTrue(inputs.keys.none { it.startsWith("postgres-") || it.startsWith("mariadb-") })
    }
}

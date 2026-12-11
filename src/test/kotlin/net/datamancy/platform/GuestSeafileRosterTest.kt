package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*
import kotlin.test.*

class GuestSeafileRosterTest {
    private fun full() = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json")))
        .jsonObject.getValue("fragments").jsonArray.map { ref ->
            requireNotNull(javaClass.getResourceAsStream("/fragments/${ref.jsonPrimitive.content}/fragment.yaml")).use { GraphFragment.lint(it.readAllBytes()) }
        }
    @Test fun `NTFY1 rendering and the native mail initializer agree without extending the Files roster`() {
        assertFalse(GuestNtfyRoster.available(full()))
        val archive = GraphFragment.lint(Files.readAllBytes(Path.of("graph/resources/fragments/v3/ntfy/r3/fragment.yaml")))
        val fs = full() + archive
        assertTrue(GuestNtfyRoster.available(fs))
        for (product in listOf("keycloak", "mailserver", "ntfy", "caddy", "keycloak-auth-gateway"))
            assertFalse(GuestNtfyRoster.available(fs.filterNot { it.product == product }))
        val files = GuestSiteRender.plan(fs).associate { it.name to it.text }
        val out = GuestNtfyRoster.templates(GuestOwnerMail.templates(files), files)
        val names = setOf("mailbox", "sender", "notifysubscriber", "notifyvisitor")
        assertEquals(names, Json.parseToJsonElement(out.getValue("mail-users.json")).jsonObject.keys)
        val allowed = names.joinToString(", ", "{", "}") { "'$it'" }
        assertContains(files.getValue("mail-bootstrap.py"), allowed)
        assertFalse(allowed in MailRuntime.siteBootstrapScript(true, true, true))
        assertEquals(files.getValue("caddy.json"), out.getValue("caddy.json").replace("(admins|operators|ntfyweb)", "(admins|operators)"))
        assertNotEquals(files.getValue("caddy.json"), out.getValue("caddy.json"))
        assertEquals(files.getValue("ntfy-config.yml") + "cache-duration: 168h\n", out.getValue("ntfy-config.yml"))
    }

    @Test fun `V4 adds two least privilege original people and changes only the files host matcher`() {
        val fs = full(); assertTrue(GuestSeafileRoster.available(fs))
        for (product in listOf("keycloak", "mailserver", "seafile", "caddy", "keycloak-auth-gateway"))
            assertFalse(GuestSeafileRoster.available(fs.filterNot { it.product == product }))
        val files = GuestSiteRender.plan(fs).associate { it.name to it.text }
        val mail = GuestOwnerMail.templates(files)
        val out = GuestSeafileRoster.templates(mail, files)
        assertEquals(mail.keys + setOf("seafile-users.json", "caddy.json"), out.keys)
        fun decode(k: String) = Json.parseToJsonElement(out.getValue(k)).jsonObject
        val baseline = Json.parseToJsonElement(mail.getValue("identity-realm.json")).jsonObject
        val realm = decode("identity-realm.json")
        val originalClients = baseline.getValue("clients").jsonArray
        val verified = buildJsonObject {
            put("name", "files-account-userinfo-email-verified"); put("protocol", "openid-connect")
            put("protocolMapper", "oidc-usermodel-property-mapper"); putJsonObject("config") {
                put("user.attribute", "emailVerified"); put("claim.name", "email_verified"); put("jsonType.label", "boolean")
                put("userinfo.token.claim", "true"); put("id.token.claim", "false"); put("access.token.claim", "false")
                put("introspection.token.claim", "false"); put("access.tokenResponse.claim", "false")
            }
        }
        val expectedClients = originalClients.map { client ->
            val c = client.jsonObject
            if (c["clientId"] != JsonPrimitive("account-console")) c
            else JsonObject(c + ("protocolMappers" to JsonArray(c.getValue("protocolMappers").jsonArray + verified)))
        }
        assertEquals((baseline + ("clients" to JsonArray(expectedClients))) - setOf("users", "groups"), realm - setOf("users", "groups"))
        assertEquals(baseline["groups"]!!.jsonArray + buildJsonObject { put("name", "files-web") }, realm["groups"]!!.jsonArray.toList())
        val users = realm["users"]!!.jsonArray; assertEquals(3, users.size); assertEquals(baseline["users"]!!.jsonArray.single(), users.first())
        val native = decode("seafile-users.json"); assertEquals(setOf("schema","owner","reader","outsider"), native.keys)
        assertEquals(Json.parseToJsonElement(files.getValue("seafile-users.json")), native["owner"])
        val accounts = Json.parseToJsonElement(out.getValue("mail-seed.json")).jsonArray.single { it.jsonObject["method"] == JsonPrimitive("x:Account/set") }
            .jsonObject["arguments"]!!.jsonObject["create"]!!.jsonObject
        val mailUsers = decode("mail-users.json"); assertEquals(setOf("sender","mailbox","filereader","fileoutsider"), mailUsers.keys)
        for ((index, r) in listOf("reader", "outsider").withIndex()) {
            val p = users[index+1].jsonObject; val field = "seafile-$r"; val login = "{{p0:policy:$field}}"
            assertEquals(JsonPrimitive("{{p0:uuid:$field-sub}}"), p["id"])
            assertEquals(JsonPrimitive(login), p["username"]); assertEquals(JsonPrimitive(false), p["emailVerified"])
            assertEquals(listOf(JsonPrimitive("/files-web")), p["groups"]!!.jsonArray.toList()); assertNull(p["clientRoles"]); assertNull(p["realmRoles"])
            assertEquals(listOf("UPDATE_PASSWORD", "CONFIGURE_TOTP"), p["requiredActions"]!!.jsonArray.map { it.jsonPrimitive.content })
            assertEquals(JsonPrimitive("{{p0:hex:$field-issuer}}"), p["credentials"]!!.jsonArray.single().jsonObject["value"])
            assertEquals(JsonPrimitive("$login@p0.home.arpa"), p["email"]); assertEquals(p["email"], native[r]!!.jsonObject["email"])
            assertEquals(JsonPrimitive("{{p0:hex:$field-native}}"), native[r]!!.jsonObject["password"])
            assertEquals(JsonPrimitive("{{p0:hex:$field-mailbox}}"), mailUsers["file$r"])
            val mailbox = accounts["file$r"]!!.jsonObject; assertEquals(JsonPrimitive(login), mailbox["name"])
            assertEquals(accounts["mailbox"]!!.jsonObject - setOf("name","credentials"), mailbox - setOf("name","credentials"))
        }
        val base = files.getValue("caddy.json"); val next = out.getValue("caddy.json")
        assertNotEquals(base, next); assertEquals(base, next.replace("(admins|operators|users|files-web)", "(admins|operators|users)"))
        fun routes(text: String) = Json.parseToJsonElement(text).jsonObject["apps"]!!.jsonObject["http"]!!.jsonObject["servers"]!!.jsonObject
            .getValue("srv0").jsonObject.getValue("routes").jsonArray
        val changed = routes(base).zip(routes(next)).filter { (a,b) -> a != b }.single().first.jsonObject
        assertEquals(listOf(JsonPrimitive("files.p0.home.arpa")), changed["match"]!!.jsonArray.single().jsonObject["host"]!!.jsonArray.toList())
        assertFails { GuestIngressInputs.filesRoster(next) }; assertFails { GuestIngressInputs.filesRoster(base.replace("(admins|operators|users)","(users)")) }
    }
}

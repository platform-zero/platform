package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*
import kotlin.test.*

class GuestHubRosterTest {
    @Test fun `Hub alternate adds subjects not workers admin roles or global membership`() {
        val fs = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json")))
            .jsonObject.getValue("fragments").jsonArray.map { ref ->
                requireNotNull(javaClass.getResourceAsStream("/fragments/${ref.jsonPrimitive.content}/fragment.yaml")).use { GraphFragment.lint(it.readAllBytes()) }
            }
        assertTrue(GuestHubRoster.available(fs))
        for (p in listOf("jupyterhub", "keycloak", "mailserver", "caddy", "keycloak-auth-gateway"))
            assertFalse(GuestHubRoster.available(fs.filterNot { it.product == p }))
        val base = GuestSiteRender.plan(fs).associate { it.name to it.text }
        val mail = GuestOwnerMail.templates(base); val alternate = GuestHubRoster.templates(mail, base)
        val name = "jupyterhub-hub-settings.json"
        assertEquals(mail.keys + setOf("caddy.json", name), alternate.keys)
        val settings = Json.parseToJsonElement(alternate.getValue(name)).jsonObject
        assertEquals(Json.parseToJsonElement(base.getValue(name)), JsonObject(settings - setOf("hubPeople", "edgeProof")))
        assertEquals(setOf("alice", "bob"), settings.getValue("servers").jsonObject.keys)
        val people = settings.getValue("hubPeople").jsonObject
        assertEquals(setOf("alice", "bob", "outsider"), people.keys)
        val realm = Json.parseToJsonElement(alternate.getValue("identity-realm.json")).jsonObject
        val users = realm.getValue("users").jsonArray
        assertEquals(4, users.size); assertEquals(JsonPrimitive(true), realm["verifyEmail"])
        for (r in people.keys) {
            val p = users.single { it.jsonObject["username"] == JsonPrimitive("{{p0:policy:hub-$r}}") }.jsonObject
            assertEquals(p["id"], people.getValue(r).jsonObject["sub"])
            assertEquals(JsonPrimitive("{{p0:hex:hub-$r-native}}"), people.getValue(r).jsonObject["password"])
            assertEquals(listOf(JsonPrimitive("/notebooks-web")), p.getValue("groups").jsonArray.toList())
            assertNull(p["realmRoles"]); assertNull(p["clientRoles"]); assertEquals(JsonPrimitive(false), p["emailVerified"])
            assertEquals(listOf("UPDATE_PASSWORD", "CONFIGURE_TOTP"), p.getValue("requiredActions").jsonArray.map { it.jsonPrimitive.content })
        }
        val ingress = alternate.getValue("caddy.json"); assertNotEquals(base.getValue("caddy.json"), ingress)
        fun routes(text: String) = Json.parseToJsonElement(text).jsonObject.getValue("apps").jsonObject
            .getValue("http").jsonObject.getValue("servers").jsonObject.getValue("srv0").jsonObject.getValue("routes").jsonArray
        val a = routes(base.getValue("caddy.json")); val b = routes(ingress); assertEquals(a.size, b.size)
        val changed = a.zip(b).single { it.first != it.second }.second.jsonObject
        assertEquals(listOf(JsonPrimitive("notebooks.p0.home.arpa")), changed.getValue("match").jsonArray.single().jsonObject.getValue("host").jsonArray.toList())
        assertContains(changed.toString(), "(admins|operators|developers|notebooks-web)")
        assertEquals(JsonPrimitive("{{p0:hex:hub-roster-edge-proof}}"), settings["edgeProof"])
        val proof = "{{p0:hex:hub-roster-edge-proof}}"
        assertEquals(2, changed.toString().split(proof).size)
        fun objects(v: JsonElement): List<JsonObject> = when(v) {
            is JsonArray -> v.flatMap(::objects)
            is JsonObject -> listOf(v) + v.values.flatMap(::objects)
            else -> emptyList()
        }
        val group = objects(changed).single { it["match"]?.toString()?.contains("|notebooks-web)") == true }
        val post = objects(group).single { it["match"] == Json.parseToJsonElement("""[{"method":["POST"],"path":["/hub/login"]}]""") }
        val serving = post.getValue("handle").jsonArray.single().jsonObject
        assertEquals(JsonPrimitive(true), post["terminal"])
        assertEquals(Json.parseToJsonElement("""[{"dial":"hub:8443"}]"""), serving["upstreams"])
        assertEquals(JsonArray(listOf(JsonPrimitive(proof))), serving.getValue("headers").jsonObject.getValue("request").jsonObject
            .getValue("set").jsonObject["X-Trusted-Proxy-Secret"])
        assertFails { GuestIngressInputs.hubRoster(ingress) }
    }
}

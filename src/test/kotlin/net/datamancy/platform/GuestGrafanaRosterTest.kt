package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*
import kotlin.test.*

class GuestGrafanaRosterTest {
    @Test fun `only the fresh Grafana matcher and its two personal identities change`() {
        val full = Json.parseToJsonElement(Files.readString(Path.of("release/p0-canonical-full.json")))
            .jsonObject.getValue("fragments").jsonArray.map { ref ->
                requireNotNull(javaClass.getResourceAsStream("/fragments/${ref.jsonPrimitive.content}/fragment.yaml"))
                    .use { GraphFragment.lint(it.readAllBytes()) }
            }
        assertTrue(GuestGrafanaRoster.available(full))
        for (id in listOf("identity-keycloak", "private-native-mailserver", "private-grafana", "private-prometheus", "private-caddy", "private-keycloak-auth-gateway"))
            assertFalse(GuestGrafanaRoster.available(full.filterNot { it.id == id }))
        val base = GuestSiteRender.plan(full).associate { it.name to it.text }
        val optedIn = GuestSiteRender.plan(full, grafanaRoster = true).associate { it.name to it.text }
        assertFalse("grafanamaintainer" in base.getValue("mail-bootstrap.py"))
        assertContains(optedIn.getValue("mail-bootstrap.py"), "{'mailbox', 'sender', 'grafanamaintainer', 'grafanaviewer'}")
        assertEquals(base - "mail-bootstrap.py", optedIn - "mail-bootstrap.py")
        val delivery = GuestOwnerMail.templates(base)
        val out = GuestGrafanaRoster.templates(full, delivery, base)
        assertEquals(delivery.keys + "caddy.json", out.keys)
        assertNotEquals(out["caddy.json"], base["caddy.json"])
        assertEquals(base["caddy.json"], out.getValue("caddy.json").replace("(admins|operators|grafana-web)", "(admins|operators)"))
        assertFails { GuestIngressInputs.grafanaRoster(out.getValue("caddy.json")) }
        fun obj(key: String) = Json.parseToJsonElement(out.getValue(key)).jsonObject
        val realm = obj("identity-realm.json"); val old = Json.parseToJsonElement(delivery.getValue("identity-realm.json")).jsonObject
        assertEquals(old - setOf("users", "groups"), realm - setOf("users", "groups"))
        val users = realm.getValue("users").jsonArray
        assertEquals(3, users.size); assertEquals(old.getValue("users").jsonArray.single(), users.first())
        val readers = obj("mail-users.json"); assertEquals(setOf("sender", "mailbox", "grafanamaintainer", "grafanaviewer"), readers.keys)
        for ((i, r) in listOf("maintainer", "viewer").withIndex()) {
            val user = users[i+1].jsonObject; val field = "grafana-$r"
            assertEquals(JsonPrimitive("{{p0:policy:$field}}"), user["username"])
            assertEquals(JsonPrimitive("{{p0:uuid:$field-sub}}"), user["id"])
            assertEquals(JsonPrimitive(false), user["emailVerified"])
            assertEquals(listOf(JsonPrimitive("/grafana-web")), user.getValue("groups").jsonArray.toList())
            assertNull(user["realmRoles"]); assertNull(user["clientRoles"])
            assertEquals(JsonPrimitive("{{p0:hex:$field-issuer}}"), user.getValue("credentials").jsonArray.single().jsonObject["value"])
            assertEquals(JsonPrimitive("{{p0:hex:$field-mailbox}}"), readers["grafana$r"])
        }
    }
}

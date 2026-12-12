package net.datamancy.platform

import kotlinx.serialization.json.*
import kotlin.test.*

class GuestWikiV3Test {
    private val source: GraphFragment get() = requireNotNull(javaClass.getResourceAsStream("/fragments/v3/wikijs/r1/fragment.yaml"))
        .use { GraphFragment.lint(it.readAllBytes()) }

    @Test fun `direct V3 projection separates migration TLS and serving privileges without issuer`() {
        val native = GuestWiki.project(source, GuestAuthGraph.Mode.direct)
        val modern = GuestWikiV3.project(native)
        assertTrue(GuestWikiV3.projected(modern))
        assertFalse(GuestWikiV3.projected(native))
        assertFalse("keycloak" in modern.providers)
        assertFalse(modern.inputs.any { it.name in setOf("identity-ca.pem", "wikijs-en.json", "wikijs-members.json") })
        val boot = modern.processes.single { it.id == "wikijs-init" }
        val daemon = modern.processes.single { it.id == "wikijs" }
        assertTrue(boot.oneShot)
        assertFalse(daemon.oneShot)
        assertTrue(boot.files.none { it.file == "wikijs-key.pem" })
        assertTrue(daemon.files.none { it.file == "wikijs-init.env" })
        assertTrue(daemon.readiness.any { "servername:'wikijs'" in it })
        assertTrue(modern.processes.single { it.id == "wikijs-db-finalize" }.command.last().contains("REVOKE INSERT, UPDATE, DELETE ON TABLE wiki.migrations"))
        val env = GuestWikiV3.inputs(modern)
        assertContains(env.getValue("wikijs-init.env"), "DB_USER=wikijs_migrate")
        assertContains(env.getValue("wikijs.env"), "DB_USER=wikijs\n")
        assertFalse(env.getValue("wikijs.env").contains("ADMIN_PASS"))
    }

    @Test fun `V3 issuer callback is exact and subject roster stays in first use`() {
        val sso = GuestWikiV3.project(GuestWiki.project(source, GuestAuthGraph.Mode.sso))
        assertEquals(listOf("wikijs-init"), sso.inputs.single { it.name == "wikijs-members.json" }.consumers)
        val env = GuestWikiV3.inputs(sso)
        assertTrue(env.getValue("wikijs-init.env").contains("WIKI_CLIENT_SECRET="))
        assertFalse(env.getValue("wikijs.env").contains("WIKI_CLIENT_SECRET="))
        val realm = buildJsonObject { putJsonArray("clients") { add(GuestWiki.client()) } }.toString()
        val client = Json.parseToJsonElement(GuestWikiV3.issuerRealm(realm)).jsonObject.getValue("clients").jsonArray.single().jsonObject
        assertEquals(JsonArray(listOf(JsonPrimitive(GuestWiki.origin + GuestWikiV3.callback))), client["redirectUris"])
        assertFailsWith<IllegalArgumentException> { GuestWikiV3.issuerRealm(GuestWikiV3.issuerRealm(realm)) }
    }
}

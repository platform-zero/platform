package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlinx.serialization.json.*

class GuestNativeSelectionTest {
    @Test fun searchAccountsAreDistinctAndUseTheSameReaderGroup() {
        val initial = """{"groups":[],"clients":[],"users":[{"username":"{{p0:policy:search-reader}}","groups":["/search-readers"]}]}"""
        val ordinary = Json.parseToJsonElement(GuestSearchClient.realm(initial)).jsonObject
        val fixture = Json.parseToJsonElement(GuestSearchClient.realm(initial, true)).jsonObject
        assertEquals(1, ordinary.getValue("clients").jsonArray.size)
        assertEquals(1, ordinary.getValue("users").jsonArray.size)
        val clients = fixture.getValue("clients").jsonArray.map { it.jsonObject }
        val users = fixture.getValue("users").jsonArray.map { it.jsonObject }
        assertEquals(3, clients.size); assertEquals(3, users.size)
        assertEquals(ordinary.getValue("clients").jsonArray.single(), clients.first())
        for (lane in listOf("research", "parked")) {
            val key = "p0-search-$lane"
            val client = clients.single { it["clientId"] == JsonPrimitive(key) }
            val user = users.single { it["serviceAccountClientId"] == JsonPrimitive(key) }
            assertEquals(JsonPrimitive("{{p0:hex:$key-client}}"), client["secret"])
            assertEquals(JsonPrimitive("{{p0:uuid:$key-sub}}"), user["id"])
            assertEquals(if (lane == "research") users.first().getValue("groups") else JsonArray(emptyList()), user["groups"])
            assertEquals(JsonPrimitive(true), client["serviceAccountsEnabled"])
            for (field in listOf("fullScopeAllowed", "standardFlowEnabled", "publicClient", "directAccessGrantsEnabled", "implicitFlowEnabled"))
                assertEquals(JsonPrimitive(false), client[field])
            assertEquals(clients.first()["protocolMappers"], client["protocolMappers"])
            assertFalse("credentials" in user)
        }
    }

    @Test fun reviewMailRequiresBothCompleteRosters() {
        fun script(chat: Boolean, forge: Boolean, full: Boolean = false) = MailRuntime.siteBootstrapScript(
            ownerMailCapable = true, masRosterCapable = chat, forgeSsoRoster = forge, fullStack = full, laneReview = true)
        assertFailsWith<IllegalArgumentException> { script(false, true) }
        assertFailsWith<IllegalArgumentException> { script(true, false) }
        assertFailsWith<IllegalArgumentException> { script(true, true, true) }
        val guard = script(true, true).lineSequence().single { "set(users) !=" in it }
        assertEquals("    if set(users) != {'mailbox', 'sender', 'elementmembera', 'elementmemberb', 'elementnonmember', " +
            "'fjowner', 'fjcollab', 'fjvisitor', 'fjexcluded'} or len(set(users.values())) != len(users):", guard)
    }

    @Test fun isolatedNativeProfilesCannotLeakIntoOtherSites() {
        val dir = Files.createTempDirectory("native-selection-")
        try {
            val input = dir.resolve("profile.json")
            val output = dir.resolve("bundle")
            fun reject(profile: JsonObject, reason: String) {
                Files.writeString(input, profile.toString())
                val error = assertFailsWith<IllegalArgumentException> {
                    CanonicalGuestCompiler.compile(input, dir.resolve("absent"), output, "/bin/false")
                }
                assertEquals(reason, error.message)
                assertFalse(Files.exists(output))
            }
            val workplace = Json.parseToJsonElement(Files.readString(Path.of("workplace/tests/stack-workplace.json"))).jsonObject
            val roots = workplace.getValue("fragments").jsonArray
            assertEquals(GuestAuthGraph.workplaceRoots, roots.map { it.jsonPrimitive.content })
            for ((key,value) in mapOf("fullStack" to JsonPrimitive(true), "authMode" to JsonPrimitive("direct"),
                "disposableLaneReview" to JsonPrimitive(true), "schemaVersion" to JsonPrimitive(1),
                "fragments" to JsonArray(roots.dropLast(1)))) {
                reject(JsonObject(workplace + (key to value)), "Workplace requires the fixed disposable native client selection")
            }
            val review = Json.parseToJsonElement(Files.readString(Path.of("workplace/tests/stack-review-sso.json"))).jsonObject
            for ((key, value) in mapOf("authMode" to JsonPrimitive("direct"), "fullStack" to JsonPrimitive(true),
                "schemaVersion" to JsonPrimitive(1), "disposableElementChat" to JsonPrimitive(true),
                "fragments" to JsonArray(review.getValue("fragments").jsonArray.reversed()))) {
                reject(JsonObject(review + (key to value)), "Lane review requires only the pinned Element and Forgejo SSO roots")
            }
            for ((name, reason) in mapOf(
                "wikijs/stack-native-sso" to "Wiki token diagnostics require isolated Wiki SSO",
                "firefly-iii/stack-native-direct" to "Personal tokens require the isolated disposable Firefly direct profile",
                "grafana/stack-native-direct" to "Service tokens require the isolated disposable Grafana direct profile",
                "searxng/stack-lanes-sso" to "Web search diagnostic requires the isolated generated SSO search roster",
                "searxng/stack-native-sso" to "Web search diagnostic requires the isolated generated SSO search roster"
            )) {
                val base = Json.parseToJsonElement(Files.readString(Path.of("qualification/journeys/$name.json"))).jsonObject
                val mode = if (base["authMode"] == JsonPrimitive("sso")) "direct" else "sso"
                val mixed = JsonArray(base.getValue("fragments").jsonArray + JsonPrimitive("v3/forgejo/r1"))
                for ((key, value) in mapOf("schemaVersion" to JsonPrimitive(1), "fullStack" to JsonPrimitive(true),
                    "authMode" to JsonPrimitive(mode), "fragments" to mixed)) {
                    reject(JsonObject(base + (key to value)), reason)
                }
                if ("disposableSearchLanes" in base) reject(JsonObject(base - "disposableSearchClient"), reason)
                for (key in listOf("disposableFinanceRoster", "disposableGrafanaRoster", "disposableSearchRoster", "disposableWebSearch")) {
                    if (key in base) reject(JsonObject(base - key), reason)
                }
            }
        } finally { dir.toFile().deleteRecursively() }
    }
}

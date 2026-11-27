package net.datamancy.platform

import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertTrue

class ManagedSavedRestoreTest {
    private val sha = "a".repeat(64)
    private val sourceId = "b".repeat(64)
    private val targetId = "c".repeat(64)
    private val lane = ManagedLaneSpec(ManagedLaneKind.WORKLANE, "22222222-2222-4222-8222-222222222222",
        "22222222-2222-4222-8222-222222222223", "saved-target", "home", "home/workspace", 512, 2048)
    private val intent = ManagedSavedRestoreIntent(
        ReleaseGeneration("q-aaaaaaaaaaaa", sha), ReleaseGeneration("q-bbbbbbbbbbbb", sha), "capture",
        sha, sha, sha, sha, sha, sha, sha, "11111111-1111-4111-8111-111111111111", sourceId,
        "original", lane.laneId, lane.session, "/original/home", "/separate/home", sha, sha, sha, sha,
        listOf("pane", "shell"), "pane", "historical-id", sourceOwnerRecordSha256 = sha)
    private val pane = Json.parseToJsonElement("""{"lane_id":"${lane.laneId}","session":"${lane.session}","window_id":"pane","agent_session_id":"historical-id","observation_only":true,"process_state":"saved-shell-not-live-agent"}""").jsonObject
    private val state = """{"name":"original","version":3,"resurrection_version":1,"start_dir":"/home/dev","windows":[{"id":"shell","cwd":"/home/dev","start_dir":"/home/dev"},{"id":"pane","cwd":"/home/dev/workspace","start_dir":"/home/dev","custom_name":"worklane-pi","agent_session_id":"historical-id","agent_session_harness":"pi"}]}"""

    @Test fun exactColdDispatchAndIndependentPaneReadback() {
        val commands = mutableListOf<List<String>>()
        val dispatch = ManagedSavedRestoreDispatch { command ->
            commands += command
            when (command.first()) {
                "saved-restore-protocol" -> buildJsonObject { put("protocol", "managed-saved-restore-v1") }
                "saved-restore-prepare", "saved-restore-start" -> buildJsonObject { put("lane_id", lane.laneId) }
                "tuios-inspect-saved" -> pane
                else -> error("unexpected dispatch")
            }
        }
        dispatch.requireSupported()
        dispatch.prepare(lane, sha)
        assertEquals(pane, dispatch.start(lane, targetId, intent))
        assertEquals(listOf(listOf("saved-restore-protocol"), listOf("saved-restore-prepare", lane.laneId, sha, "512"),
            listOf("saved-restore-start", lane.laneId, targetId, sha), listOf("tuios-inspect-saved", lane.laneId)), commands)
    }

    @Test fun unsupportedBinaryAndForeignOrReusedAuthorityRefuseBeforeStart() {
        val commands = mutableListOf<List<String>>()
        val dispatch = ManagedSavedRestoreDispatch { command -> commands += command; JsonObject(emptyMap()) }
        assertFails { dispatch.requireSupported() }
        assertFails { dispatch.start(lane, sourceId, intent) }
        assertFails { dispatch.start(lane, targetId, intent.copy(sourceStoppedProofSha256 = "")) }
        assertFails { dispatch.start(lane, targetId, intent.copy(sourceOwnerRecordSha256 = "")) }
        assertFails { dispatch.start(lane, targetId, intent.copy(targetLaneId = intent.sourceLaneId)) }
        assertFails { dispatch.start(lane, targetId, intent.copy(targetSession = intent.sourceSession)) }
        assertFails { dispatch.start(lane, targetId, intent.copy(target = intent.source)) }
        assertFails { dispatch.start(lane.copy(kind = ManagedLaneKind.PI), targetId, intent) }
        assertEquals(listOf(listOf("saved-restore-protocol")), commands)
    }

    @Test fun rejectsLiveOrForeignPaneWithoutFallback() {
        for ((key, value) in listOf("window_id" to "different", "process_state" to "live-agent", "session" to "foreign")) {
            val commands = mutableListOf<String>()
            val dispatch = ManagedSavedRestoreDispatch { command ->
                commands += command.first()
                if (command.first() == "saved-restore-start") buildJsonObject { put("lane_id", lane.laneId) }
                else JsonObject(pane + (key to JsonPrimitive(value)))
            }
            assertFails { dispatch.start(lane, targetId, intent) }
            assertEquals(listOf("saved-restore-start", "tuios-inspect-saved"), commands)
        }
    }

    @Test fun projectsOnlyTheSessionNameAndRejectsUnknownStartupFields() {
        fun project(text: String, windowIds: List<String> = intent.windowIds, target: String = lane.session) =
            Json.parseToJsonElement(ManagedSavedState.project(text.encodeToByteArray(), "original", target,
                windowIds, intent.windowId, intent.savedAgentSessionId).decodeToString())
        val original = Json.parseToJsonElement(state).jsonObject
        assertEquals(JsonObject(original + ("name" to JsonPrimitive(lane.session))), project(state))
        for (foreign in listOf("", state.replace("original", "wrong"), state.replace("historical-id", "different"),
            state.replace("/home/dev/workspace", "/root"), state.replace("\"id\":\"shell\"", "\"id\":\"pane\""),
            state.replace("\"title\"", "\"command\""),
            state.replace("\"id\":\"pane\"", "\"id\":\"pane\",\"command\":\"pi\"" )).filter { it != state }) {
            assertFails { project(foreign) }
        }
        assertFails { project(state, emptyList()) }
        assertFails { project(state, target = "original") }
        assertTrue(original.getValue("name").jsonPrimitive.content == "original")
    }
}

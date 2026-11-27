package net.datamancy.platform

import java.nio.file.Path
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** Pure source-registry/Podman relation; no native command, source or guest launched. */
class ManagedSourceLaneReadbackTest {
    private val lane = ManagedLaneSpec(ManagedLaneKind.WORKLANE,
        "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222",
        "original", "home", "home/workspace", 1024, 2048)
    private val root = Path.of("/mnt/media/p0-v3/release-generations/q-111111111111/managed/worklane")
    private val home = root.parent.resolve("home").toString()
    private val name = "worklane-original-${lane.laneId}"
    private val imageId = "sha256:${"b".repeat(64)}"
    private fun registry(state: String = "stopped") = buildJsonObject {
        put("state", state)
        putJsonObject("spec") {
            put("id", lane.laneId); put("session_name", lane.session)
            put("container_name", name); put("project_path", home)
            putJsonObject("profile") { put("image", imageId) }
        }
    }
    private fun container(running: Boolean = false, source: String = home) = buildJsonObject {
        put("Name", "/$name"); put("Image", imageId)
        putJsonObject("State") { put("Running", running) }
        putJsonObject("Config") { putJsonObject("Labels") {
            put("io.worklane.id", lane.laneId)
            put("io.worklane.name", lane.session)
            put("io.worklane.config-sha256", "c".repeat(64))
        } }
        put("Mounts", buildJsonArray { add(buildJsonObject {
            put("Destination", "/home/dev"); put("Source", source)
        }) })
    }
    private fun verify(state: String = "stopped", running: Boolean = false,
        source: String = home) = NativeManagedLaneBackend.verifyStoppedSourceLane(lane, root,
        "q-111111111111", "a".repeat(64), imageId, registry(state), container(running, source))

    @Test fun `stopped original exact source registry and container return typed owner readback`() {
        val observed = verify()
        assertEquals("q-111111111111", observed.sourceGeneration)
        assertEquals(lane.laneId, observed.sourceLaneId)
        assertEquals(name, observed.sourceContainerName)
        assertEquals(home, observed.sourceManagedHome)
    }
    @Test fun `running source or foreign mount cannot become stopped original proof`() {
        assertFailsWith<IllegalArgumentException> { verify(state = "running") }
        assertFailsWith<IllegalArgumentException> { verify(running = true) }
        assertFailsWith<IllegalArgumentException> { verify(source = "/tmp/foreign") }
        val foreign = container().toMutableMap().apply { put("Image", kotlinx.serialization.json.JsonPrimitive("sha256:${"d".repeat(64)}")) }
        assertFailsWith<IllegalArgumentException> {
            NativeManagedLaneBackend.verifyStoppedSourceLane(lane, root, "q-111111111111",
                "a".repeat(64), imageId, registry(), kotlinx.serialization.json.JsonObject(foreign))
        }
    }
}

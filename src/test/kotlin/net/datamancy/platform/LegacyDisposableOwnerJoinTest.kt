package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*
import kotlin.test.*

class LegacyDisposableOwnerJoinTest {
    private val generation = "q-0123456789ab"
    private val hash = "a".repeat(64)
    private val members = setOf("$generation-foundation", "$generation-sql-cache")
    private val success = GenerationOutcome("isolate", hash, true, fences = members.associateWith { "fence-$it" })

    private fun fixture(test: (Path) -> Unit) {
        val root = Files.createTempDirectory("legacy-owner-join-")
        try { test(root) }
        finally { Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }
    private fun put(root: Path, path: String, bytes: String) = ReleasePrivateFiles.save(root.resolve(path), bytes.encodeToByteArray())
    private fun intent(root: Path) = put(root, "isolate.intent.json", Json.encodeToString(GenerationIntent("isolate", hash)))
    private fun outcome(root: Path, observed: GenerationOutcome) = put(root, "isolate.result.json", Json.encodeToString(observed))
    private fun phaseIntent(root: Path, name: String) = put(root, "$name.intent.json",
        """{"argvSha256":"$hash","generation":"$generation","mayHaveEffects":true,"replayPermitted":false}""")
    private fun phaseResult(root: Path, name: String) = put(root, "$name.result.json",
        """{"stdoutSha256":"$hash","stderrSha256":"$hash","exitCode":0}""")

    @Test fun `first scoped isolation is one original attempt and its full direct ACK is reused`() = fixture { root ->
        var first = 0
        assertFails { DisposableTestAdmission.requireLegacyIsolation(root, hash, members, false) { first++ } }
        assertEquals(success, DisposableTestAdmission.requireLegacyIsolation(root, hash, members, true) {
            first++
            intent(root)
            outcome(root, success)
        })
        repeat(2) { assertEquals(success, DisposableTestAdmission.requireLegacyIsolation(root, hash, members, true) { first++ }) }
        assertEquals(1, first)
    }

    @Test fun `uncertain failed partial or separately reconciled stop cannot trigger replay or clear`() = fixture { root ->
        var first = 0
        put(root, "isolate-reconcile-r-0123456789ab.intent.json", "{}")
        assertFails { DisposableTestAdmission.requireLegacyIsolation(root, hash, members, true) { first++ } }
        intent(root)
        val original = Files.readAllBytes(root.resolve("isolate.intent.json"))
        assertFails { DisposableTestAdmission.requireLegacyIsolation(root, hash, members, true) { first++ } }
        outcome(root, success.copy(fences = emptyMap()))
        assertFails { DisposableTestAdmission.requireLegacyIsolation(root, hash, members, true) { first++ } }
        Files.delete(root.resolve("isolate.result.json"))
        outcome(root, success.copy(passed = false, failureType = "interrupted"))
        assertFails { DisposableTestAdmission.requireLegacyIsolation(root, hash, members, true) { first++ } }
        assertEquals(0, first)
        assertContentEquals(original, Files.readAllBytes(root.resolve("isolate.intent.json")))
    }

    @Test fun `no prepare only accepts paired harmless phases and no target footprint`() = fixture { root ->
        val runtime = Files.createDirectory(root.resolve("runtime"))
        assertNull(DisposableTestAdmission.legacyPreparation(root))
        assertTrue(DisposableTestAdmission.legacyPhases(root, generation, noPrepare = true).isEmpty())
        DisposableTestAdmission.requireNoLegacyTargets(root, runtime, generation)
        phaseIntent(root, "assembly-plan")
        assertFails { DisposableTestAdmission.legacyPhases(root, generation, noPrepare = true) }
        phaseResult(root, "assembly-plan")
        assertEquals(listOf("assembly-plan"), DisposableTestAdmission.legacyPhases(root, generation, noPrepare = true).map { it.name })
        phaseIntent(root, "stage")
        phaseResult(root, "stage")
        assertFails { DisposableTestAdmission.legacyPhases(root, generation, noPrepare = true) }
        assertEquals(listOf("assembly-plan", "stage"), DisposableTestAdmission.legacyPhases(root, generation, noPrepare = false).map { it.name })
        put(root, "prepare-intent.json", "{}")
        assertFails { DisposableTestAdmission.legacyPreparation(root) }
        Files.createDirectory(runtime.resolve("$generation-foundation"))
        assertFails { DisposableTestAdmission.requireNoLegacyTargets(root, runtime, generation) }
    }

    @Test fun `same CID allows state and endpoint drift but refuses replacement or configuration drift`() {
        val cid = "b".repeat(64)
        val running = Json.parseToJsonElement("""{"Id":"$cid","Name":"/owned","Image":"$hash","Config":{"User":"999"},"HostConfig":{"ReadonlyRootfs":true},"State":{"Running":true},"NetworkSettings":{"old":true}}""").jsonObject
        val kind = DisposableTestResourceLedger.Kind.CONTAINER
        val receiptHash = ReleaseLocks.sha256(LegacyDisposableResourceReclaimer.identityProjection(kind, running).toString().encodeToByteArray())
        val ack = DisposableTestResourceLedger.Ack(intentSha256 = hash, exactId = cid, readbackSha256 = receiptHash)
        val stopped = JsonObject(running + mapOf("State" to JsonObject(emptyMap()), "NetworkSettings" to JsonObject(emptyMap())))
        assertEquals(cid, PrivateDeployment.legacyJourneyContainer(ack, stopped))
        assertEquals(cid, PrivateDeployment.legacyJourneyContainer(ack, running))
        assertFails { PrivateDeployment.legacyJourneyContainer(ack, JsonObject(stopped + ("Id" to JsonPrimitive(hash)))) }
        assertFails { PrivateDeployment.legacyJourneyContainer(ack, JsonObject(stopped + ("Config" to JsonObject(emptyMap())))) }
    }
}

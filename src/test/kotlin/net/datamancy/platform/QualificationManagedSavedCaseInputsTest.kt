package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import kotlin.test.*

class QualificationManagedSavedCaseInputsTest {
    private val inputs = QualificationManagedSavedCaseInputs
    private val json = Json { encodeDefaults = true }
    private val native = QualificationExecutionMode.HOST_NATIVE
    private fun definition(service: String) = buildJsonObject {
        put("serviceId", service); put("surface", "HEADLESS"); put("variant", "NATIVE"); put("journey", "workflow")
        put("runner", "scripts/qualified-runner.py"); put("adapter", "runners/$service-native.py")
    }
    @Test fun exactRestoreSelectorsAndHistoricalControls() {
        for (service in listOf("worklane", "tuios")) {
            val row = definition(service)
            assertTrue(inputs.selected(row, "RESTORE", native))
            assertFalse(inputs.selected(row, "INSTALL", native))
            assertFalse(inputs.selected(JsonObject(row + ("variant" to JsonPrimitive("BROWSER"))), "RESTORE", native))
            assertFalse(inputs.selected(JsonObject(row + ("journey" to JsonPrimitive("smoke"))), "RESTORE", native))
            assertFails { inputs.selected(row, "RESTORE", QualificationExecutionMode.QCLIENT_RUNNER) }
            assertFails { inputs.selected(JsonObject(row + ("adapter" to JsonPrimitive("runners/pi-native.py"))), "RESTORE", native) }
        }
        assertFalse(inputs.selected(definition("pi"), "RESTORE", native))
    }

    private class Fixture {
        val hash = "a".repeat(64)
        val source = ReleaseGeneration("q-111111111111", hash)
        val target = ReleaseGeneration("q-222222222222", "b".repeat(64))
        val capture = KopiaSnapshotReceipt(id = "cap-111111111111", generation = source.id, bundleSha256 = hash,
            snapshotId = "b".repeat(32), rootObjectId = "c".repeat(20), manifestSha256 = hash, files = 1,
            plaintextBytes = 64, image = "localhost/kopia@sha256:$hash", imageId = hash)
        val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val dir = Files.createTempDirectory("saved-case-inputs-", mode).toRealPath()
        val proofs = Files.createDirectory(dir.resolve("owner-proofs"), mode)
        fun pin(name: String, content: String): ActivationInput {
            val file = dir.resolve(name)
            val bytes = content.encodeToByteArray()
            ReleasePrivateFiles.save(file, bytes)
            return ActivationInput(file.toString(), ReleaseLocks.sha256(bytes))
        }
        fun member(generation: ReleaseGeneration): GenerationPin {
            val name = "${generation.id}-v2"
            val spec = PrivateDeploymentSpec(name = name, volumes = emptyList(), processes = listOf(
                RuntimeProcess("app", "app", hash, 1000)))
            return GenerationPin(GenerationMember(name), hash, emptyMap(), hash, spec)
        }
        val targetPin = member(target)
        val held = pin("held.json", "offline-fixture-held-capture")
        val listener = ListenerBridgeQuiesceResult("offline", hash, source.id, target.id, hash, held.sha256, capture.id)
        val scope = RestoredOwnerScope(source, target, member(source), targetPin,
            pin("stopped.json", Json.encodeToString(listener)), listener, held,
            pin("ready.json", Json.encodeToString(RuntimeAudit(targetPin.spec.name, targetPin.runtimeFingerprint, 1, null,
                listOf(RuntimeStatus("app", "running", null))))), emptyList(), emptyMap(), emptyMap(), emptyMap(), emptyMap(),
            "offline", emptySet())
    }
    @Test fun pinsOriginalIsolationCreateNewWithoutPiProof() {
        Fixture().apply {
            val output = inputs.projectIsolation(dir, scope, capture)
            val copied = ReleasePrivateFiles.read(proofs.resolve("target-isolation.json"))
            assertEquals(JsonPrimitive(ReleaseLocks.sha256(copied)), output.getValue("targetIsolationProofSha256"))
            val proof = json.parseToJsonElement(copied.decodeToString()).jsonObject
            assertEquals(JsonPrimitive(scope.readiness.sha256), proof["targetPrivateReadinessSha256"])
            assertEquals(JsonPrimitive(listener.sourceStoppedProofSha256), proof["sourceStoppedProofSha256"])
            assertEquals(JsonPrimitive(true), proof["targetIngressAbsent"])
            assertFalse(Files.exists(proofs.resolve("restore-startup.json")))
            assertFails { inputs.projectIsolation(dir, scope, capture) }
        }
    }
    @Test fun missingOrAlteredOwnerInputsDoNotProduceIsolation() {
        Fixture().apply {
            assertFails { inputs.projectIsolation(dir, scope.copy(heldCapture = null), capture) }
            assertFails { inputs.projectIsolation(dir, scope, capture.copy(id = "cap-222222222222")) }
            Files.writeString(Path.of(scope.readiness.path), "{}")
            assertFails { inputs.projectIsolation(dir, scope, capture) }
            assertFalse(Files.exists(proofs.resolve("target-isolation.json")))
        }
    }
}

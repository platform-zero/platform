package net.datamancy.platform

import java.nio.file.Path
import kotlinx.serialization.json.*

/** Saved-only CASE_PREPARE admission. Ordinary and Pi startup contracts are separate. */
internal object QualificationManagedSavedCaseInputs {
    fun selected(definition: JsonObject, phase: String, mode: QualificationExecutionMode): Boolean {
        val service = definition["serviceId"]?.jsonPrimitive?.content
        if (phase != "RESTORE" || service !in setOf("worklane", "tuios") ||
            definition["surface"] != JsonPrimitive("HEADLESS") || definition["variant"] != JsonPrimitive("NATIVE") ||
            definition["journey"] != JsonPrimitive("workflow")) return false
        require(mode == QualificationExecutionMode.HOST_NATIVE &&
            definition["runner"] == JsonPrimitive("scripts/qualified-runner.py") &&
            definition["adapter"] == JsonPrimitive("runners/$service-native.py")) {
            "Wrong saved managed case runner or mode"
        }
        return true
    }

    /** This pin describes the retained owner's acknowledged fence/readiness, not a new native
     * observation or a legacy fresh-Pi startup receipt. CASE_START pins the same raw records. */
    fun projectIsolation(dir: Path, owner: RestoredOwnerScope, capture: KopiaSnapshotReceipt): Map<String, JsonElement> {
        val held = requireNotNull(owner.heldCapture) { "Saved restore requires retained original capture" }
        fun pinned(pin: ActivationInput) = ReleasePrivateFiles.read(Path.of(pin.path), 1048576).also {
            require(ReleaseLocks.sha256(it) == pin.sha256)
        }
        val stopped = Json.decodeFromString<ListenerBridgeQuiesceResult>(pinned(owner.quiescence).decodeToString(throwOnInvalidSequence = true))
        val ready = Json.decodeFromString<RuntimeAudit>(pinned(owner.readiness).decodeToString(throwOnInvalidSequence = true))
        pinned(held)
        val target = owner.targetPin
        require(capture.generation == owner.source.id && capture.bundleSha256 == owner.source.bundleSha256 &&
            owner.source.id != owner.target.id && stopped == owner.listener && stopped.sourceGeneration == owner.source.id &&
            stopped.targetGeneration == owner.target.id && savedHex(stopped.sourceStoppedProofSha256) &&
            stopped.heldCaptureSha256 == held.sha256 && stopped.captureId == capture.id &&
            target.spec.name == "${owner.target.id}-v2" && target.spec.ingress == null && target.spec.nativeIngress == null &&
            "ingress-egress" !in target.spec.networks && ready.name == target.spec.name &&
            ready.fingerprint == target.runtimeFingerprint && ready.maintenanceId == null &&
            ready.statuses.size == target.spec.processes.size && target.spec.processes.all { process ->
                ready.statuses.single { it.id == process.id }.let {
                    if (process.oneShot) it.state in setOf("completed", "exited") && it.exitCode == 0
                    else it.state == "running" && it.exitCode == null
                }
            }) { "Saved restore scope lacks matching stopped source and isolated target readiness" }
        val isolation = buildJsonObject {
            put("sourceGeneration", owner.source.id); put("targetGeneration", owner.target.id)
            put("sourceStoppedProofSha256", stopped.sourceStoppedProofSha256)
            put("targetPrivateReadinessSha256", owner.readiness.sha256)
            put("targetManifestSha256", target.manifestSha256); put("targetFingerprint", target.runtimeFingerprint)
            put("targetIngressAbsent", true)
        }.toString().encodeToByteArray()
        ReleasePrivateFiles.save(dir.resolve("owner-proofs/target-isolation.json"), isolation)
        return mapOf("targetIsolationProofSha256" to JsonPrimitive(ReleaseLocks.sha256(isolation)))
    }
}

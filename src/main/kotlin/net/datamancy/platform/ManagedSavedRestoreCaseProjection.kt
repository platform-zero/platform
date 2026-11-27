package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** Internal owner selection; not accepted in release request JSON or case context. */
@Serializable internal data class ManagedSavedRestorePlan(val suiteId: String, val source: ReleaseGeneration,
    val targetGeneration: String, val captureId: String, val manifest: ActivationInput, val binding: ActivationInput,
    val originalWorklane: ActivationInput, val originalTuios: ActivationInput, val auxiliary: ActivationInput) {
    fun original() = ManagedSavedRestoreOwner.OriginalInstall(originalWorklane, originalTuios)
}

@Serializable internal data class ManagedSavedRestoreDeferral(val plan: ManagedSavedRestorePlan, val target: ReleaseGeneration)

/** A separately reviewed owner record, never taken from an adapter's proposed context. */
@Serializable internal data class ManagedSavedRestoreAuxiliary(val suiteId: String, val source: ReleaseGeneration,
    val targetGeneration: String, val captureId: String, val bindingSha256: String, val manifestSha256: String,
    val contexts: Map<String, JsonObject>)

internal object ManagedSavedRestoreCaseProjection {
    private val json = Json { encodeDefaults = true }
    private val services = setOf("worklane", "tuios")
    private const val name = ManagedSavedRestoreOwner.BASE_NAME
    private const val deferred = "$name.deferred.json"
    val hashes = linkedMapOf("managedSavedRestoreIntentSha256" to "$name.intent.json",
        "managedSavedRestoreColdSha256" to "$name.cold.result.json",
        "managedSavedRestoreResultSha256" to "$name.result.json",
        "managedSavedRestoreAuxiliarySha256" to "$name.auxiliary.json")
    private fun read(path: Path, max: Int = 1048576) = ReleasePrivateFiles.read(path, max)
    private fun pinned(pin: ActivationInput, max: Int = 1048576) = read(Path.of(pin.path), max).also {
        require(ReleaseLocks.sha256(it) == pin.sha256) { "Managed owner input pin changed" }
    }
    private fun obj(raw: ByteArray) = json.parseToJsonElement(raw.decodeToString(throwOnInvalidSequence = true)).jsonObject
    private fun field(o: JsonObject, key: String) = o.getValue(key).jsonPrimitive.content
    private fun pin(path: Path, bytes: ByteArray = read(path)) = ActivationInput(path.toString(), ReleaseLocks.sha256(bytes))

    fun plan(base: Path, invocation: ReleaseAcceptanceInvocation, operation: String, source: ReleaseGeneration,
        target: String, capture: String): ManagedSavedRestorePlan? {
        val manifest = obj(pinned(invocation.manifest, 4194304))
        if (!QualificationExecutionPolicy.savedManagedRestoreSelected(manifest)) return null
        source.validate()
        require(operation in setOf("execute-staged", "execute-qualified") &&
            target != source.id && target.matches(Regex("q-[a-f0-9]{12}")) && capture.matches(Regex("cap-[a-f0-9]{12}")))
        val binding = obj(pinned(invocation.input))
        val trial = field(binding, "trialId")
        require(trial.matches(Regex("[a-z][a-z0-9-]{0,63}")) && field(binding, "phase") == "RESTORE" &&
            field(binding, "generationId") == target)
        val suite = QualificationOwnerControl.suiteId(invocation, operation)
        val prefix = if (operation == "execute-staged") "staged" else "phase"
        val originalPhase = obj(read(Path.of(invocation.journal).parent.resolve("$prefix-$trial-install.result.json")))
        val phase = originalPhase.getValue("invocation").jsonObject
        val original = phase.getValue("binding").jsonObject
        require(originalPhase["passed"] == JsonPrimitive(true) && originalPhase.getValue("failureType") == JsonNull &&
            savedHex(field(originalPhase, "resultsSha256")) && field(phase, "journalHead") == invocation.expectedHead &&
            (phase["stagedOnly"] == JsonPrimitive(true)) == (operation == "execute-staged") &&
            original == JsonObject(binding + ("phase" to JsonPrimitive("INSTALL")) + ("generationId" to JsonPrimitive(source.id))))
        val artifactRoot = Path.of(field(phase, "artifactRoot"))
        ReleasePrivateFiles.directory(artifactRoot)
        val closures = originalPhase.getValue("caseClosureSha256").jsonObject
        fun completed(service: String): ActivationInput {
            val key = "$service--workflow--headless--native"
            val dir = artifactRoot.resolve(key)
            val intentPath = dir.resolve("intent.json")
            val intentBytes = read(intentPath, 65536)
            val intent = obj(intentBytes)
            val context = read(dir.resolve("context.json"), 4194304)
            val result = obj(read(dir.resolve("result.json")))
            val nativeBytes = read(dir.resolve("native-result.json"))
            val native = obj(nativeBytes)
            val oracle = pin(dir.resolve("oracle.json"))
            val gate = json.decodeFromString<OwnerCaseGate>(read(dir.resolve("qualification-case-gate.json")).decodeToString())
            val closureBytes = read(dir.resolve("case-closure.json"))
            val closure = json.decodeFromString<OwnerCaseFenced>(closureBytes.decodeToString())
            val assertionMap = native.getValue("assertions").jsonObject
            require(intent.getValue("binding") == original && field(intent, "serviceId") == service &&
                field(intent, "surface") == "HEADLESS" && field(intent, "variant") == "NATIVE" &&
                field(intent, "journey") == "workflow" && field(intent, "manifestSha256") == invocation.manifest.sha256 &&
                field(intent, "contextSha256") == ReleaseLocks.sha256(context) && result.getValue("invocation") == intent &&
                result["passed"] == JsonPrimitive(true) && result["finished"] == JsonPrimitive(true) && result["exitCode"] == JsonPrimitive(0) &&
                result["failureType"] == JsonNull && field(result, "observationSha256") == ReleaseLocks.sha256(nativeBytes) &&
                native["schemaVersion"] == JsonPrimitive(2) && field(native, "invocationId") == field(intent, "invocationId") &&
                field(native, "phase") == "INSTALL" && field(native, "generationId") == source.id &&
                listOf("serviceId", "surface", "variant", "journey").all { native[it] == intent[it] } &&
                assertionMap.isNotEmpty() && assertionMap.keys == intent.getValue("requiredAssertions").jsonArray.map { it.jsonPrimitive.content }.toSet() &&
                assertionMap.values.all { it == JsonPrimitive(true) } && native["artifacts"] == result["artifactHashes"] &&
                field(result.getValue("artifactHashes").jsonObject, "oracle.json") == oracle.sha256 &&
                gate.schemaVersion == 2 && gate.invocationId == field(intent, "invocationId") && gate.mode == "HOST_NATIVE" &&
                gate.caseIntentSha256 == ReleaseLocks.sha256(intentBytes) && gate.contextSha256 == ReleaseLocks.sha256(context) &&
                gate.client == null && gate.ingress == null && gate.sourceStopped == null &&
                closure == OwnerCaseFenced(gate.invocationId, null, null) && closures[key] == JsonPrimitive(ReleaseLocks.sha256(closureBytes))) {
                "Exact original managed INSTALL case or native fence is absent or changed"
            }
            require(savedHex(field(obj(pinned(oracle)), "containerId")))
            return oracle
        }
        val worklane = completed("worklane")
        val tuios = completed("tuios")
        val auxiliary = pin(base.resolve(source.id).resolve("qualification-managed-auxiliary/$suite.json"))
        return ManagedSavedRestorePlan(suite, source, target, capture, invocation.manifest, invocation.input,
            worklane, tuios, auxiliary).also { auxiliary(it) }
    }

    private fun auxiliary(plan: ManagedSavedRestorePlan): ManagedSavedRestoreAuxiliary =
        json.decodeFromString<ManagedSavedRestoreAuxiliary>(pinned(plan.auxiliary).decodeToString()).also { a ->
            require(a.suiteId == plan.suiteId && a.source == plan.source && a.targetGeneration == plan.targetGeneration &&
                a.captureId == plan.captureId && a.bindingSha256 == plan.binding.sha256 && a.manifestSha256 == plan.manifest.sha256 &&
                a.contexts.keys == services)
            for ((service, context) in a.contexts) {
                val roots = listOf("home", "configHome", "dataHome", "runtimeDir", "graphRoot", "runRoot")
                val paths = roots.map { Path.of(field(context, it)) }
                val sourceRoot = Path.of(plan.auxiliary.path).parent.parent
                val targetRoot = sourceRoot.parent.resolve(plan.targetGeneration)
                require(paths.all { p -> p.isAbsolute && p.normalize() == p &&
                    listOf(sourceRoot, targetRoot).none { p.startsWith(it) || it.startsWith(p) } })
                val roles = if (service == "worklane") listOf("foreignLaneId", "lifecycleLaneId", "retirementLaneId") else listOf("livePiLaneId")
                val ids = roles.map { field(context, it) }
                require(ids.distinct().size == ids.size && ids.all { java.util.UUID.fromString(it).toString() == it } &&
                    context.getValue("laneBindings").jsonObject.keys == ids.toSet())
                require(context.keys == (roots + roles + listOf("laneBindings", "podman", "podmanSha256", "worklane",
                    "worklaneSha256", "storageConfig", "storageConfigSha256")).toSet())
            }
        }

    fun marker(root: Path) = root.resolve(deferred)
    fun recordDeferred(root: Path, plan: ManagedSavedRestorePlan, target: ReleaseGeneration) {
        require(root.fileName.toString() == target.id && plan.targetGeneration == target.id)
        ReleasePrivateFiles.save(marker(root), json.encodeToString(ManagedSavedRestoreDeferral(plan, target)).encodeToByteArray())
    }
    fun requireDeferred(root: Path, plan: ManagedSavedRestorePlan?, target: ReleaseGeneration) {
        if (plan == null) require(Files.notExists(marker(root), NOFOLLOW_LINKS)) { "Deferred managed restore cannot fall back" }
        else require(json.decodeFromString<ManagedSavedRestoreDeferral>(read(marker(root)).decodeToString()) ==
            ManagedSavedRestoreDeferral(plan, target)) { "Deferred graph startup has foreign owner custody" }
    }

    /** Independent resume/aggregate reader: graph isolation is not a saved-lane fence. */
    fun fencePin(root: Path, source: ReleaseGeneration, target: ReleaseGeneration, requireStarted: Boolean = false): ActivationInput? {
        val intentPath = root.resolve("$name.intent.json")
        if (Files.notExists(intentPath, NOFOLLOW_LINKS)) {
            require(!requireStarted || Files.notExists(marker(root), NOFOLLOW_LINKS))
            return null
        }
        val record = json.decodeFromString<ManagedSavedRestoreDeferral>(read(marker(root)).decodeToString())
        val intentRaw = read(intentPath)
        val intent = json.decodeFromString<ManagedSavedRestoreIntent>(intentRaw.decodeToString())
        val coldRaw = read(root.resolve("$name.cold.result.json"))
        val cold = json.decodeFromString<ManagedSavedRestoreCold>(coldRaw.decodeToString())
        val fencePath = root.resolve("$name.fence.result.json")
        val fenceRaw = read(fencePath, 65536)
        val fence = json.decodeFromString<ManagedSavedRestoreFence>(fenceRaw.decodeToString())
        require(record.target == target && record.plan.source == source && record.plan.captureId == intent.captureId &&
            intent.source == source && intent.target == target && cold.targetContainerId != intent.sourceContainerId &&
            savedHex(cold.targetContainerId) && cold.intentSha256 == ReleaseLocks.sha256(intentRaw) &&
            ReleasePrivateFiles.read(root.resolve("$name.fence.intent.json")).contentEquals(coldRaw) &&
            fence == ManagedSavedRestoreFence(cold.intentSha256, ReleaseLocks.sha256(coldRaw), cold.targetContainerId))
        return pin(fencePath, fenceRaw)
    }

    fun selected(restored: RestoredOwnerScope?, service: String, surface: String, variant: String, journey: String,
        phase: String): Boolean = restored?.managedSavedRestore != null &&
        QualificationExecutionPolicy.managedSourceLaneRequired(service, surface, variant, journey, phase)

    /** Called in actual CASE_PREPARE after original-source authorization and the
     * existing target isolation projection. Native context is derived from the sealed target,
     * not the caller's legacy same-target Pi inputs. */
    fun prepare(dir: Path, service: String, proposed: JsonObject, restored: RestoredOwnerScope,
        bundle: GenerationBundle, base: Path = GenerationRuntime.BASE): Map<String, JsonElement> {
        val plan = requireNotNull(restored.managedSavedRestore)
        require(service in services && proposed.keys.intersect(hashes.keys).isEmpty())
        val original = if (service == "worklane") plan.originalWorklane else plan.originalTuios
        require(Path.of(field(proposed, "sourceInvocation")).parent.resolve("oracle.json") == Path.of(original.path))
        pinned(original)
        val targetRoot = base.resolve(restored.target.id)
        requireDeferred(targetRoot, plan, restored.target)
        val pins = hashes.values.take(3).map { targetRoot.resolve(it) }.map { read(it) }
        val (intentRaw, coldRaw, resultRaw) = pins
        val intent = json.decodeFromString<ManagedSavedRestoreIntent>(intentRaw.decodeToString())
        val cold = json.decodeFromString<ManagedSavedRestoreCold>(coldRaw.decodeToString())
        val result = json.decodeFromString<ManagedSavedRestoreResult>(resultRaw.decodeToString())
        val intentSha = ReleaseLocks.sha256(intentRaw)
        require(intent.source == plan.source && intent.target == restored.target && intent.captureId == plan.captureId &&
            intent.quiescenceSha256 == restored.quiescence.sha256 && intent.sourceStoppedProofSha256 == restored.listener.sourceStoppedProofSha256 &&
            intent.worklaneInstallOracleSha256 == plan.originalWorklane.sha256 && intent.tuiosInstallOracleSha256 == plan.originalTuios.sha256 &&
            cold.intentSha256 == intentSha && result.intentSha256 == intentSha && result.coldResultSha256 == ReleaseLocks.sha256(coldRaw) &&
            result.targetContainerId == cold.targetContainerId && cold.targetContainerId != intent.sourceContainerId &&
            savedHex(cold.targetContainerId) && savedHex(cold.targetConfigSha256))
        val targetPlan = requireNotNull(bundle.request.managedLanes).also { it.validate(restored.target.id) }
        val lane = targetPlan.lanes.first()
        val native = targetPlan.native
        val control = targetRoot.resolve("managed/control")
        require(Path.of(native.storageConfig.path) == control.resolve("storage.conf") &&
            Path.of(native.manifest.path) == targetRoot.resolve("managed/inputs/target-lane.toml"))
        require(lane.laneId == intent.targetLaneId && lane.session == intent.targetSession &&
            native.manifest.sha256 == intent.targetManifestSha256 && native.worklane.sha256 == intent.worklaneSha256 &&
            targetRoot.resolve("managed/${lane.home}").toString() == intent.targetManagedHome)
        val primary = buildJsonObject {
            put("laneId", lane.laneId); put("worklane", native.worklane.path); put("worklaneSha256", native.worklane.sha256)
            put("podman", native.podman.path); put("podmanSha256", native.podman.sha256)
            put("storageConfig", native.storageConfig.path); put("storageConfigSha256", native.storageConfig.sha256)
            put("home", control.resolve("home").toString()); put("configHome", control.resolve("config").toString())
            put("dataHome", control.resolve("data").toString()); put("runtimeDir", control.resolve("run").toString())
            put("graphRoot", control.resolve("data/containers/storage").toString())
            put("runRoot", control.resolve("run/containers").toString())
            putJsonObject("laneBindings") { putJsonObject(lane.laneId) {
                put("projectPath", intent.targetManagedHome); put("imageId", requireNotNull(native.imageArchive).expectedImageId)
                put("configSha256", cold.targetConfigSha256)
            } }
        }
        require(proposed.keys.intersect(primary.keys).isEmpty()) { "Saved fixture native context is owner-derived" }
        val auxiliaryRaw = buildJsonObject {
            put("intentSha256", intentSha)
            put("nativeContext", auxiliary(plan).contexts.getValue(service))
        }.toString().encodeToByteArray()
        val proofRoot = dir.resolve("owner-proofs")
        val payloads = pins + listOf(auxiliaryRaw)
        val outputs = hashes.entries.zip(payloads).associate { (field, bytes) ->
            val proof = proofRoot.resolve(field.value)
            ReleasePrivateFiles.save(proof, bytes)
            field.key to JsonPrimitive(ReleaseLocks.sha256(bytes))
        }
        return outputs + primary
    }
}

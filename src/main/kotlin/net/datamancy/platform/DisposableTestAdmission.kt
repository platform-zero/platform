package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.*

/** Exact legacy test-generation entry; ordinary retained generations do not acquire a disposition. */
internal object DisposableTestAdmission {
    val workspace: Path = Path.of("/mnt/media/p0-v3/image-acquisition-receipts/private-generation-test-workspace")
    private val id = Regex("q-[a-f0-9]{12}")
    private val sha = Regex("[0-9a-f]{64}")
    private fun read(file: Path) = Json.parseToJsonElement(ReleasePrivateFiles.read(file, 16384).decodeToString(throwOnInvalidSequence = true)).jsonObject
    private fun JsonObject.text(key: String) = getValue(key).jsonPrimitive.content
    fun enrolled(generation: String): Boolean = id.matches(generation) && !InstallationNetworkLedger.absent(workspace.resolve(generation))

    fun select(bundle: GenerationBundle, expected: String, enrollmentSha: String): DisposableTestResourceLedger {
        val generation = bundle.request.id
        require(enrolled(generation) && sha.matches(enrollmentSha) && bundle.request.store == RuntimeStore.LEGACY &&
            bundle.request.forgejoCi == null && bundle.request.managedLanes == null && bundle.request.rssPlan == null &&
            bundle.members.all { it.spec.executionBackend == RuntimeExecutionBackend.DIRECT_PODMAN_V1 &&
                it.spec.ingress == null && it.spec.nativeIngress == null && it.spec.store == RuntimeStore.LEGACY }) {
            "Disposable test resources require the exact supported legacy test graph"
        }
        val root = workspace.resolve(generation)
        val disposition = current(generation, enrollmentSha)
        val artifact = workspace.resolveSibling("p0v3-generation-${generation.removePrefix("q-")}")
        require(disposition.text("artifact") == artifact.toString() &&
            ReleaseLocks.sha256(ReleasePrivateFiles.read(artifact.resolve("request.json"), 16384)) == disposition.text("definitionSha256"))
        requirePreparedPaths(root, bundle, expected)
        return DisposableTestResourceLedger.declare(root, plan(bundle, expected, enrollmentSha))
    }

    fun requirePreparedPaths(root: Path, bundle: GenerationBundle, expected: String) {
        val generation = bundle.request.id
        require(legacyPreparation(root)?.bundleSha == expected)
        val preparation = read(root.resolve("prepare-ack.json"))
        val paths = listOf(GenerationRuntime.BASE.resolve(generation)) + bundle.members.flatMap { pin ->
            listOf(PrivateDeployment.BASE.resolve(pin.spec.name), PrivateDeployment.BASE.resolve("${pin.spec.name}.json"))
        }
        val prepared = preparation.getValue("resources").jsonArray.map { it.jsonObject }.associateBy { it.text("path") }
        require(prepared.size == paths.size && prepared.keys == paths.map(Path::toString).toSet())
        paths.forEach { path ->
            val proof = prepared.getValue(path.toString())
            val attrs = Files.readAttributes(path, "unix:dev,ino", java.nio.file.LinkOption.NOFOLLOW_LINKS)
            require((attrs.getValue("dev") as Number).toLong() == proof.getValue("device").jsonPrimitive.long &&
                (attrs.getValue("ino") as Number).toLong() == proof.getValue("inode").jsonPrimitive.long)
            if (path.toString().endsWith(".json")) require(proof.text("sha256") ==
                ReleaseLocks.sha256(ReleasePrivateFiles.read(path, 4194304)))
        }
    }

    fun requireCurrent(ledger: DisposableTestResourceLedger, allowJourneyChild: Boolean = false) {
        current(ledger.plan.generation, ledger.plan.enrollmentSha256, allowJourneyChild)
    }

    fun legacyReuse(generation: String): DisposableTestResourceLedger {
        require(enrolled(generation))
        val root = workspace.resolve(generation)
        val enrolledSha = ReleaseLocks.sha256(ReleasePrivateFiles.read(root.resolve("disposition.json"), 16384))
        current(generation, enrolledSha, allowJourneyChild = true)
        return DisposableTestResourceLedger.open(root, enrolledSha)
    }

    private fun current(generation: String, enrollmentSha: String, allowJourneyChild: Boolean = false): JsonObject {
        require(id.matches(generation))
        val root = workspace.resolve(generation)
        val bytes = ReleasePrivateFiles.read(root.resolve("disposition.json"), 16384)
        val disposition = Json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
        require(ReleaseLocks.sha256(bytes) == enrollmentSha && disposition.text("generation") == generation &&
            disposition.text("scope") == "private-generation-test/v1" && disposition.text("disposition") == "DISPOSABLE" &&
            disposition.text("workspace") == workspace.toString() && disposition.text("store") == RuntimeStore.LEGACY.name &&
            InstallationNetworkLedger.absent(root.resolve("retirement-request.json")))
        val work = Files.readAttributes(workspace, "unix:dev,ino", java.nio.file.LinkOption.NOFOLLOW_LINKS)
        require(disposition["schemaVersion"] == JsonPrimitive(1) && disposition.getValue("workspaceIdentity").jsonArray.map {
            it.jsonPrimitive.long
        } == listOf("dev", "ino").map { (work.getValue(it) as Number).toLong() })
        val owner = disposition.getValue("owner").jsonObject
        val pid = owner.getValue("pid").jsonPrimitive.long
        val parent = ProcessHandle.current().parent().orElseThrow()
        val callerMatches = parent.pid() == pid || allowJourneyChild && parent.parent().orElseThrow().pid() == pid
        require(callerMatches && QuadletNativeLockProof.startTicks(pid) == owner.getValue("startTicks").jsonPrimitive.long &&
            QuadletNativeLockProof.heldBy(workspace.resolve("workspace.lock"), pid) &&
            Files.readString(Path.of("/proc/sys/kernel/random/boot_id")).trim() == owner.text("bootId")) {
            "Disposable test original runner no longer owns its workspace"
        }
        val ns = Files.readAttributes(Path.of("/proc/$pid/ns/pid"), "unix:dev,ino")
        require(owner.getValue("pidNamespace").jsonArray.map { it.jsonPrimitive.long } ==
            listOf("dev", "ino").map { (ns.getValue(it) as Number).toLong() })
        return disposition
    }

    fun requireLegacyWorkspaceOwner(): Long {
        ReleasePrivateFiles.directory(workspace)
        val parent = ProcessHandle.current().parent().orElseThrow().pid()
        require(QuadletNativeLockProof.heldBy(workspace.resolve("workspace.lock"), parent)) {
            "Legacy test admission requires the direct Python workspace owner"
        }
        return parent
    }

    internal data class LegacyRetirement(val root: Path, val generation: String, val enrollmentSha: String,
        val bundleSha: String?, val noAttemptEvidenceSha: String?, val stageDirectlyAcknowledged: Boolean, val recheck: () -> Unit)

    internal data class LegacyPhase(val name: String, val exit: Int, val intentSha: String, val resultSha: String)

    /** Check the original parent wait receipt; unpaired intents or results cannot become proof. */
    internal fun legacyPhases(artifact: Path, generation: String, noPrepare: Boolean): List<LegacyPhase> {
        if (InstallationNetworkLedger.absent(artifact)) return emptyList()
        ReleasePrivateFiles.directory(artifact)
        fun names(suffix: String) = Files.newDirectoryStream(artifact, "*$suffix").use { paths ->
            paths.take(129).map { it.fileName.toString().removeSuffix(suffix) }.sorted()
        }
        val names = names(".intent.json")
        require(names.size <= 128 && names == names(".result.json")) { "Original legacy test child phase has no direct result" }
        return names.map { name ->
            require(name.matches(Regex("[a-z][a-z0-9-]{0,95}")) && (!noPrepare || name in setOf("fleet-before", "assembly-plan", "fleet-after"))) {
                "Cannot prove absence of legacy preparation or stage attempts"
            }
            val original = ReleasePrivateFiles.read(artifact.resolve("$name.intent.json"), 16384)
            val observed = ReleasePrivateFiles.read(artifact.resolve("$name.result.json"), 16384)
            val plan = Json.parseToJsonElement(original.decodeToString(throwOnInvalidSequence = true)).jsonObject
            val result = Json.parseToJsonElement(observed.decodeToString(throwOnInvalidSequence = true)).jsonObject
            val exit = requireNotNull(result["exitCode"]?.jsonPrimitive?.intOrNull)
            require(plan.keys == setOf("argvSha256", "generation", "mayHaveEffects", "replayPermitted") &&
                plan.text("generation") == generation && sha.matches(plan.text("argvSha256")) &&
                plan["mayHaveEffects"] == JsonPrimitive(true) && plan["replayPermitted"] == JsonPrimitive(false) &&
                result.keys == setOf("exitCode", "stdoutSha256", "stderrSha256") && exit in -64..255 &&
                sha.matches(result.text("stdoutSha256")) && sha.matches(result.text("stderrSha256")))
            LegacyPhase(name, exit, ReleaseLocks.sha256(original), ReleaseLocks.sha256(observed))
        }
    }

    internal fun requireNoLegacyTargets(base: Path, runtimeBase: Path, generation: String) {
        require(id.matches(generation) && InstallationNetworkLedger.absent(base.resolve(generation)) &&
            InstallationNetworkLedger.absent(runtimeBase.resolve(generation)) &&
            InstallationNetworkLedger.absent(runtimeBase.resolve("$generation.json")) &&
            Files.newDirectoryStream(runtimeBase, "$generation-*").use { !it.iterator().hasNext() }) {
            "Legacy no-attempt proof cannot adopt an existing generation or member"
        }
    }

    /** Only the original stop can clear this lane. The caller holds the full mutation and member cohort. */
    internal fun requireLegacyIsolation(root: Path, expected: String, members: Set<String>, firstAllowed: Boolean,
        first: () -> Unit): GenerationOutcome {
        val intent = root.resolve("isolate.intent.json")
        val result = root.resolve("isolate.result.json")
        if (InstallationNetworkLedger.absent(intent)) {
            require(firstAllowed && InstallationNetworkLedger.absent(result) &&
                Files.newDirectoryStream(root, "isolate-reconcile-*").use { !it.iterator().hasNext() }) {
                "No fresh legacy first isolation authority"
            }
            first()
        }
        val planned = Json.decodeFromString<GenerationIntent>(ReleasePrivateFiles.read(intent, 16384).decodeToString(throwOnInvalidSequence = true))
        val observed = Json.decodeFromString<GenerationOutcome>(ReleasePrivateFiles.read(result, 16384).decodeToString(throwOnInvalidSequence = true))
        require(planned == GenerationIntent("isolate", expected) && observed.action == "isolate" &&
            observed.bundleSha256 == expected && observed.priorIntentSha256 == null && observed.passed && observed.failureType == null &&
            members.isNotEmpty() && observed.fences.keys == members && observed.fences.values.all { it.isNotBlank() }) {
            "No acknowledged complete original legacy isolation; do not replay or remove"
        }
        return observed
    }

    internal data class LegacyPreparation(val intentSha: String, val ackSha: String, val bundleSha: String)

    /** Null means no original prepare records; a partial pair is never a no-attempt proof. */
    internal fun legacyPreparation(root: Path): LegacyPreparation? {
        val intent = root.resolve("prepare-intent.json")
        val ack = root.resolve("prepare-ack.json")
        val intentAbsent = InstallationNetworkLedger.absent(intent)
        require(intentAbsent == InstallationNetworkLedger.absent(ack)) { "Original legacy preparation outcome uncertain; do not clear" }
        if (intentAbsent) return null
        val intentSha = ReleaseLocks.sha256(ReleasePrivateFiles.read(intent, 16384))
        val ackRaw = ReleasePrivateFiles.read(ack, 16384)
        val observed = Json.parseToJsonElement(ackRaw.decodeToString(throwOnInvalidSequence = true)).jsonObject
        val bundleSha = observed.text("bundleSha256")
        require(observed["schemaVersion"] == JsonPrimitive(1) && observed.text("intentSha256") == intentSha && sha.matches(bundleSha)) {
            "Unbound original legacy preparation ACK"
        }
        return LegacyPreparation(intentSha, ReleaseLocks.sha256(ackRaw), bundleSha)
    }

    /** Maintenance joins the original runner's custody separately from activation permission.
     * An unfinished Python child phase is not evidence that the test workload is quiescent. */
    fun legacyRetirement(generation: String, enrollmentSha: String, cause: String): LegacyRetirement {
        require(enrolled(generation) && sha.matches(enrollmentSha) && cause in setOf("PASS", "FAIL", "CANCEL", "ABANDONED"))
        val root = workspace.resolve(generation)
        val parent = requireLegacyWorkspaceOwner()
        val dispositionPath = root.resolve("disposition.json")
        val rawDisposition = ReleasePrivateFiles.read(dispositionPath, 16384)
        val original = Json.parseToJsonElement(rawDisposition.decodeToString(throwOnInvalidSequence = true)).jsonObject
        val workspaceIdentity = Files.readAttributes(workspace, "unix:dev,ino", java.nio.file.LinkOption.NOFOLLOW_LINKS)
        require(ReleaseLocks.sha256(rawDisposition) == enrollmentSha && original["schemaVersion"] == JsonPrimitive(1) &&
            original.text("scope") == "private-generation-test/v1" && original.text("disposition") == "DISPOSABLE" &&
            original.text("generation") == generation && original.text("workspace") == workspace.toString() &&
            original.text("store") == RuntimeStore.LEGACY.name && original.getValue("workspaceIdentity").jsonArray.map { it.jsonPrimitive.long } ==
                listOf("dev", "ino").map { (workspaceIdentity.getValue(it) as Number).toLong() })
        val artifact = workspace.resolveSibling("p0v3-generation-${generation.removePrefix("q-")}")
        require(original.text("artifact") == artifact.toString() && sha.matches(original.text("definitionSha256")))
        val definitionPath = artifact.resolve("request.json")
        val definition = if (InstallationNetworkLedger.absent(definitionPath)) null else ReleasePrivateFiles.read(definitionPath, 16384)
        if (definition != null) require(ReleaseLocks.sha256(definition) == original.text("definitionSha256"))
        val owner = original.getValue("owner").jsonObject
        val pid = owner.getValue("pid").jsonPrimitive.long
        val ticks = owner.getValue("startTicks").jsonPrimitive.long
        val pidNamespace = Files.readAttributes(Path.of("/proc/self/ns/pid"), "unix:dev,ino")
        require(pid > 1 && ticks > 0 && owner.getValue("pidNamespace").jsonArray.map { it.jsonPrimitive.long } ==
            listOf("dev", "ino").map { (pidNamespace.getValue(it) as Number).toLong() } &&
            Files.readString(Path.of("/proc/sys/kernel/random/boot_id")).trim() == owner.text("bootId")) {
            "Legacy test original owner boot or namespace not established"
        }
        val preparation = legacyPreparation(root)
        val bundle = preparation?.also { requireNotNull(definition) }?.bundleSha
        val request = root.resolve("retirement-request.json")
        val requestRaw = if (cause == "ABANDONED") null else ReleasePrivateFiles.read(request, 16384)
        if (requestRaw != null) {
            val terminal = Json.parseToJsonElement(requestRaw.decodeToString(throwOnInvalidSequence = true)).jsonObject
            require(terminal["schemaVersion"] == JsonPrimitive(1) && terminal.text("generation") == generation &&
                terminal.text("enrollmentSha256") == enrollmentSha && terminal.text("outcome") == cause &&
                terminal["bundleSha256"] == (bundle?.let(::JsonPrimitive) ?: JsonNull) && (cause != "PASS" || bundle != null)) {
                "Unbound legacy test retirement request"
            }
        }
        val phases = legacyPhases(artifact, generation, noPrepare = bundle == null)
        require(bundle == null || phases.any { it.name == "prepare" && it.exit == 0 }) {
            "Legacy prepared bundle lacks its direct Python prepare receipt"
        }
        val recheck = {
            require(QuadletNativeLockProof.heldBy(workspace.resolve("workspace.lock"), parent) &&
                ReleasePrivateFiles.read(dispositionPath, 16384).contentEquals(rawDisposition)) {
                "Legacy test maintenance lost original workspace custody"
            }
            require(legacyPreparation(root) == preparation && legacyPhases(artifact, generation, noPrepare = bundle == null) == phases)
            if (preparation == null) require(InstallationNetworkLedger.absent(root.resolve("resource-plan.json")))
            if (definition == null) require(InstallationNetworkLedger.absent(definitionPath))
            else require(ReleasePrivateFiles.read(definitionPath, 16384).contentEquals(definition))
            if (requestRaw == null) require(InstallationNetworkLedger.absent(request))
            else require(ReleasePrivateFiles.read(request, 16384).contentEquals(requestRaw))
            if (pid == parent) require(requestRaw != null && QuadletNativeLockProof.startTicks(pid) == ticks) {
                "Live legacy owner did not supply terminal request"
            } else require(InstallationNetworkLedger.absent(Path.of("/proc/$pid")) || QuadletNativeLockProof.startTicks(pid) != ticks) {
                "Original legacy test owner is still present"
            }
        }
        recheck()
        val evidence = if (bundle == null) ReleaseLocks.sha256((listOf("legacy-no-prepare-attempt/v1", enrollmentSha, cause,
            requestRaw?.let(ReleaseLocks::sha256) ?: "NO-ORIGINAL-COMPLETION") + phases.flatMap {
                listOf(it.name, it.intentSha, it.resultSha)
            }).joinToString("\n").encodeToByteArray()) else null
        return LegacyRetirement(root, generation, enrollmentSha, bundle, evidence,
            phases.any { it.name == "stage" && it.exit == 0 }, recheck)
    }

    internal fun plan(bundle: GenerationBundle, expected: String, enrollmentSha: String): DisposableTestResourceLedger.Plan {
        val resources = bundle.members.flatMap { pin ->
            val spec = pin.spec
            fun row(kind: DisposableTestResourceLedger.Kind, logical: String, name: String,
                disposition: DisposableTestResourceLedger.Disposition) = DisposableTestResourceLedger.Resource(
                kind, spec.name, logical, name, disposition, pin.runtimeFingerprint)
            val disposable = DisposableTestResourceLedger.Disposition.DISPOSABLE
            val kept = DisposableTestResourceLedger.Disposition.RETAINED_DATA
            val borrowed = DisposableTestResourceLedger.Disposition.BORROWED
            fun native(id: String) = "p0v3-live-${spec.name}-$id"
            listOf(row(DisposableTestResourceLedger.Kind.EVIDENCE, "runtime-owner",
                PrivateDeployment.BASE.resolve(spec.name).resolve("runtime.owner").toString(), DisposableTestResourceLedger.Disposition.EVIDENCE)) +
                spec.networks.map { row(DisposableTestResourceLedger.Kind.NETWORK, it, native(it), disposable) } +
                spec.volumes.map { row(DisposableTestResourceLedger.Kind.VOLUME, "volume-${it.id}", native("volume-${it.id}"), kept) } +
                spec.processes.flatMap { it.files }.map { "file-${it.file}" }.distinct().sorted().map {
                    row(DisposableTestResourceLedger.Kind.SECRET, it, native(it), disposable)
                } + spec.processes.map { row(DisposableTestResourceLedger.Kind.CONTAINER, it.id, native(it.id), disposable) } +
                spec.processes.distinctBy { it.image }.map {
                    row(DisposableTestResourceLedger.Kind.IMAGE, it.id, it.image, borrowed)
                }
        }
        return DisposableTestResourceLedger.Plan(generation = bundle.request.id, store = bundle.request.store,
            enrollmentSha256 = enrollmentSha, bundleSha256 = expected, resources = resources)
    }
}

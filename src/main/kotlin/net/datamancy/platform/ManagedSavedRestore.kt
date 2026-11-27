package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** Separate from managed-start: this record carries no broker, live-agent or promotion authority. */
@Serializable internal data class ManagedSavedRestoreIntent(
    val source: ReleaseGeneration, val target: ReleaseGeneration, val captureId: String,
    val quiescenceSha256: String, val sourceStoppedProofSha256: String, val readinessSha256: String,
    val importResultSha256: String, val originalOracleSha256: String, val tuiosInstallOracleSha256: String,
    val worklaneInstallOracleSha256: String, val sourceLaneId: String, val sourceContainerId: String,
    val sourceSession: String, val targetLaneId: String, val targetSession: String,
    val sourceManagedHome: String, val targetManagedHome: String, val targetManifestSha256: String,
    val worklaneSha256: String, val sourceStateSha256: String, val targetStateSha256: String,
    val windowIds: List<String>, val windowId: String, val savedAgentSessionId: String,
    val protocol: String = ManagedSavedRestoreDispatch.PROTOCOL,
    val suppressedTuiosConfigSha256: String? = null,
    val sourceOwnerRecordSha256: String)

@Serializable internal data class ManagedSavedRestoreResult(
    val intentSha256: String, val coldResultSha256: String, val targetContainerId: String,
    val pane: JsonObject
)

/** Fixed production argv and the native readback contract. No alternative start/fallback. */
internal class ManagedSavedRestoreDispatch(private val laneCommand: (List<String>) -> JsonObject) {
    companion object { const val PROTOCOL = "managed-saved-restore-v1" }
    fun requireSupported() {
        require(laneCommand(listOf("saved-restore-protocol")) == buildJsonObject { put("protocol", PROTOCOL) }) {
            "Selected Worklane executable does not implement qualification saved restore"
        }
    }
    fun prepare(lane: ManagedLaneSpec, state: String) {
        require(lane.kind == ManagedLaneKind.WORKLANE && savedHex(state))
        require(laneCommand(listOf("saved-restore-prepare", lane.laneId, state, lane.memoryMiB.toString())) ==
            buildJsonObject { put("lane_id", lane.laneId) })
    }
    fun start(lane: ManagedLaneSpec, cid: String, intent: ManagedSavedRestoreIntent): JsonObject {
        require(lane.kind == ManagedLaneKind.WORKLANE && savedHex(cid) && cid != intent.sourceContainerId &&
            intent.source.id != intent.target.id && intent.sourceLaneId != intent.targetLaneId &&
            intent.sourceSession != intent.targetSession && intent.sourceManagedHome != intent.targetManagedHome &&
            lane.laneId == intent.targetLaneId && lane.session == intent.targetSession && intent.protocol == PROTOCOL &&
            listOf(intent.sourceStoppedProofSha256, intent.quiescenceSha256, intent.sourceOwnerRecordSha256,
                intent.sourceContainerId, intent.targetStateSha256).all(::savedHex))
        require(laneCommand(listOf("saved-restore-start", lane.laneId, cid, intent.targetStateSha256)) ==
            buildJsonObject { put("lane_id", lane.laneId) })
        return laneCommand(listOf("tuios-inspect-saved", lane.laneId)).also { pane ->
            require(pane == buildJsonObject {
                put("lane_id", lane.laneId); put("session", lane.session); put("window_id", intent.windowId)
                put("agent_session_id", intent.savedAgentSessionId); put("observation_only", true)
                put("process_state", "saved-shell-not-live-agent")
            }) { "Selected target did not expose the original inert pane" }
        }
    }
}

internal fun savedHex(text: String) = text.matches(Regex("[a-f0-9]{64}"))

/** The pinned 0.11.1 state format. Reject unknown persistence fields before allowing systemd to load it. */
internal object ManagedSavedState {
    const val LIMIT = 1048576
    private val names = Regex("[a-z][a-z0-9-]{0,40}")
    private val fields = setOf("name", "restored", "start_dir", "windows", "focused_window_id", "current_workspace",
        "workspace_focus", "focus_history", "master_ratio", "auto_tiling", "width", "height", "session_id",
        "resurrection_version", "version")
    private val windowFields = setOf("id", "title", "custom_name", "x", "y", "width", "height", "z", "workspace",
        "pty_id", "cwd", "start_dir", "unplaced", "agent_session_id", "agent_session_harness")
    fun path(home: Path, session: String): Path {
        require(names.matches(session))
        return home.resolve(".local/state/tuios/sessions/$session.json")
    }
    fun read(path: Path): ByteArray {
        require(path.toRealPath() == path && Files.isRegularFile(path, NOFOLLOW_LINKS) &&
            (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid &&
            (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toLong() == 1L &&
            Files.getPosixFilePermissions(path).none { it.name in setOf("GROUP_WRITE", "OTHERS_WRITE") }) {
            "Saved state must be the owned single-link file in the selected home"
        }
        return Files.newInputStream(path, NOFOLLOW_LINKS).use { it.readNBytes(LIMIT + 1) }.also {
            require(it.size in 1..LIMIT)
        }
    }
    private fun scopedDirectory(value: JsonElement?) {
        val field = value?.jsonPrimitive?.takeIf { it.isString }?.content ?: error("Missing saved working directory")
        val path = Path.of(field)
        require(path.normalize() == path && path.startsWith("/home/dev")) { "Foreign saved working directory" }
    }
    fun project(bytes: ByteArray, source: String, target: String, windows: List<String>, pane: String, conversation: String): ByteArray {
        require(names.matches(source) && names.matches(target) && source != target && windows.size in 1..128 &&
            windows.distinct().sorted() == windows && windows.all { it.matches(Regex("[a-zA-Z0-9-]{1,128}")) } &&
            pane in windows && conversation.matches(Regex("[a-zA-Z0-9_-]{1,128}")))
        val state = Json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
        require(state.keys.all { it in fields } && state["name"] == JsonPrimitive(source) &&
            state["version"] == JsonPrimitive(3) && state["resurrection_version"] == JsonPrimitive(1))
        scopedDirectory(state["start_dir"])
        val actual = state.getValue("windows").jsonArray.map { it.jsonObject }
        require(actual.size == windows.size && actual.map { it.getValue("id").jsonPrimitive.content }.sorted() == windows)
        actual.forEach {
            require(it.keys.all { key -> key in windowFields } && it.values.all { field -> field is JsonPrimitive })
            scopedDirectory(it["cwd"]); scopedDirectory(it["start_dir"])
        }
        val original = actual.single { it["id"] == JsonPrimitive(pane) }
        require(original["custom_name"] == JsonPrimitive("worklane-pi") &&
            original["agent_session_id"] == JsonPrimitive(conversation) && original["agent_session_harness"] == JsonPrimitive("pi"))
        // Rebind the daemon's physical session key, not the original windows/historical conversation IDs.
        return Json.encodeToString(JsonObject(state + ("name" to JsonPrimitive(target)))).encodeToByteArray()
    }
}

/** Only the real held RESTORE owner may call this entry; do not expose it as a public CLI verb. */
internal object ManagedSavedRestoreOwner {
    private val json = Json { encodeDefaults = true }
    const val BASE_NAME = "managed-saved-restore"
    data class OriginalInstall(val worklane: ActivationInput, val tuios: ActivationInput)
    private fun bytes(pin: ActivationInput): ByteArray = ReleasePrivateFiles.read(Path.of(pin.path), 1048576).also {
        require(ReleaseLocks.sha256(it) == pin.sha256) { "Owner pin changed" }
    }
    private fun rawObject(bytes: ByteArray) = json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
    private fun sealed(identity: ReleaseGeneration): GenerationBundle {
        identity.validate()
        val bytes = ReleasePrivateFiles.read(GenerationRuntime.BASE.resolve(identity.id).resolve("bundle.json"))
        require(ReleaseLocks.sha256(bytes) == identity.bundleSha256)
        return json.decodeFromString<GenerationBundle>(bytes.decodeToString(throwOnInvalidSequence = true)).also {
            require(it.request.id == identity.id && it.request.store == RuntimeStore.CANONICAL_V2)
            SiteOwnerships.checkSealed(it)
        }
    }
    /** Reopens the exact held capture or direct stop record (whose bridge receipt has no captureId). */
    fun verifyStoppedOwnerRecord(scope: RestoredOwnerScope, capture: String): String {
        scope.source.validate(); scope.target.validate()
        require(capture.matches(Regex("cap-[a-f0-9]{12}")))
        val quiescence = json.decodeFromString<ListenerBridgeQuiesceResult>(bytes(scope.quiescence).decodeToString(throwOnInvalidSequence = true))
        val expectedListenerOperation = quiescence.operation.also { require(it.matches(Regex("r-[a-f0-9]{12}"))) }
        val listenerRoot = Path.of("/mnt/media/p0-v3/ingress-succession").resolve(scope.site)
        require(quiescence == scope.listener && quiescence.sourceGeneration == scope.source.id &&
            quiescence.targetGeneration == scope.target.id && savedHex(quiescence.sourceStoppedProofSha256) &&
            Path.of(scope.quiescence.path) == listenerRoot.resolve("$expectedListenerOperation.bridge-result.json"))
        val listenerIntent = ReleasePrivateFiles.read(listenerRoot.resolve("$expectedListenerOperation.intent.json"), 65536)
        require(ReleaseLocks.sha256(listenerIntent) == quiescence.intentSha256 &&
            json.decodeFromString<ListenerSuccessionBinding>(listenerIntent.decodeToString(throwOnInvalidSequence = true)) ==
                ListenerSuccessionBinding(expectedListenerOperation, scope.site, scope.source.id, scope.sourcePin.runtimeFingerprint,
                    scope.target.id, scope.targetPin.runtimeFingerprint, scope.approvedHosts))
        val sourceRoot = GenerationRuntime.BASE.resolve(scope.source.id)
        val targetRoot = GenerationRuntime.BASE.resolve(scope.target.id)
        val readyPath = Path.of(scope.readiness.path)
        val suite = readyPath.parent.fileName.toString()
        require(suite.matches(Regex("[a-f0-9]{24}")) &&
            readyPath == targetRoot.resolve("qualification-restored/$suite/private-readiness.json"))
        val readiness = rawObject(bytes(scope.readiness))
        require(scope.targetPin.spec.ingress == null && "ingress-egress" !in scope.targetPin.spec.networks &&
            readiness["fingerprint"] == JsonPrimitive(scope.targetPin.runtimeFingerprint))
        return if (scope.heldCapture == null) {
            require(quiescence.heldCaptureSha256 == null && quiescence.captureId == null)
            val directBytes = ReleasePrivateFiles.read(sourceRoot.resolve("qualification-direct/$suite/quiesce.result.json"), 65536)
            val direct = json.decodeFromString<RestoredDirectSourceQuiesce>(directBytes.decodeToString(throwOnInvalidSequence = true))
            require(direct.schemaVersion == 2 && direct.suiteId == suite && direct.source == scope.source &&
                direct.target == scope.target && direct.captureId == capture && direct.fences.keys == setOf(scope.sourcePin.spec.name))
            ReleaseLocks.sha256(directBytes)
        } else {
            require(Path.of(scope.heldCapture.path) == sourceRoot.resolve("backups/$capture/held.json"))
            val held = json.decodeFromString<GenerationHeldCapture>(bytes(scope.heldCapture).decodeToString(throwOnInvalidSequence = true))
            held.validate()
            require(quiescence.captureId == capture && quiescence.heldCaptureSha256 == scope.heldCapture.sha256 &&
                held.snapshot.id == capture && held.access.generation == scope.source.id && held.access.bundleSha256 == scope.source.bundleSha256)
            scope.heldCapture.sha256
        }
    }
    private fun requireNoFreshStart(root: Path) {
        require(listOf("managed-start.intent.json", "managed-start.result.json", "managed/control/run/broker.sock")
            .all { Files.notExists(root.resolve(it), NOFOLLOW_LINKS) }) {
            "Saved-only fixture overlaps an ordinary managed/Pi start"
        }
    }
    private fun requireSafeHome(home: Path) {
        require(listOf(".config/systemd", ".local/share/systemd", ".config/environment.d", ".config/autostart",
            ".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshenv", ".zprofile",
            ".zlogin", ".pam_environment").all { Files.notExists(home.resolve(it), NOFOLLOW_LINKS) }) {
            "Captured home includes unreviewed shell or daemon startup configuration"
        }
        val zsh = home.resolve(".zshrc")
        if (!Files.notExists(zsh, NOFOLLOW_LINKS)) require(ManagedSavedState.read(zsh).contentEquals(
            "cd \"\${WORKLANE_WORKSPACE:-\$HOME}\" 2>/dev/null || true\n".encodeToByteArray()))
        for (relative in listOf(".tmp", ".config", ".config/tuios")) {
            val directory = home.resolve(relative)
            if (!Files.notExists(directory, NOFOLLOW_LINKS)) require(Files.isDirectory(directory, NOFOLLOW_LINKS) &&
                directory.toRealPath() == directory)
        }
    }

    fun start(scope: RestoredOwnerScope, original: OriginalInstall): ManagedSavedRestoreResult {
        require(scope.source.id != scope.target.id)
        val sourceBundle = sealed(scope.source)
        val targetBundle = sealed(scope.target)
        val owner = requireNotNull(sourceBundle.ownership)
        require(scope.sourcePin in sourceBundle.members && scope.targetPin in targetBundle.members &&
            scope.site == owner.contract.site && scope.approvedHosts == owner.approvedHosts &&
            targetBundle.ownership == null && targetBundle.ownedUpdate == null)
        val snapshot = requireNotNull(targetBundle.recoverySourceKopia)
        require(snapshot.generation == scope.source.id && snapshot.bundleSha256 == scope.source.bundleSha256)
        val sourceRoot = GenerationRuntime.BASE.resolve(scope.source.id)
        val root = GenerationRuntime.BASE.resolve(scope.target.id)
        val admitted = requireNotNull(scope.managedSavedRestore) { "No deferred managed RESTORE owner custody" }
        require(admitted.source == scope.source && admitted.targetGeneration == scope.target.id &&
            admitted.captureId == snapshot.id && admitted.original() == original)
        ManagedSavedRestoreCaseProjection.requireDeferred(root, admitted, scope.target)
        val sourcePlan = requireNotNull(sourceBundle.request.managedLanes).also { it.validate(scope.source.id) }
        val plan = requireNotNull(targetBundle.request.managedLanes).also { it.validate(scope.target.id) }
        val lane = plan.lanes.first()
        val sourceLane = sourcePlan.lanes.first()
        require(lane.laneId != sourceLane.laneId && lane.session != sourceLane.session)
        requireNoFreshStart(root)
        val intentPath = root.resolve("$BASE_NAME.intent.json")
        val coldPath = root.resolve("$BASE_NAME.cold.result.json")
        val resultPath = root.resolve("$BASE_NAME.result.json")
        require(listOf(intentPath, coldPath, resultPath).all { Files.notExists(it, NOFOLLOW_LINKS) }) {
            "Saved restore already attempted; reconcile, never replay"
        }
        val importBytes = ReleasePrivateFiles.read(root.resolve("managed-import.intent.json"), 1048576)
        val imported = json.decodeFromString<ManagedImportIntent>(importBytes.decodeToString(throwOnInvalidSequence = true))
        val captureId = imported.captureId
        require(captureId == snapshot.id && imported.sourceGeneration == scope.source.id &&
            imported.sourceBundleSha256 == scope.source.bundleSha256 && imported.targetGeneration == scope.target.id &&
            imported.targetBundleSha256 == scope.target.bundleSha256 &&
            imported.targetPlanSha256 == ReleaseLocks.sha256(json.encodeToString(plan).encodeToByteArray()))
        val resultBytes = ReleasePrivateFiles.read(root.resolve("managed-import.result.json"), 1048576)
        val importedResult = json.decodeFromString<ManagedImportResult>(resultBytes.decodeToString(throwOnInvalidSequence = true))
        require(importedResult.intentSha256 == ReleaseLocks.sha256(importBytes))
        for ((op, evidence) in listOf(ManagedLaneOperation.IMPORT to importedResult.imports,
            ManagedLaneOperation.PREPARE to importedResult.preparations)) {
            require(evidence.keys == ManagedLaneKind.entries.toSet() && plan.lanes.all { selected ->
                val e = evidence.getValue(selected.kind)
                e.operation == op && e.operationId == captureId && e.laneId == selected.laneId &&
                    e.generation == scope.target.id && e.isolated && savedHex(e.resultSha256)
            })
        }
        val oracleBytes = ReleasePrivateFiles.read(root.resolve("managed-import.source-oracle.json"), 1048576)
        require(ReleaseLocks.sha256(oracleBytes) == imported.oracleSha256)
        val oracle = json.decodeFromString<ManagedLaneCaptureOracle>(oracleBytes.decodeToString(throwOnInvalidSequence = true))
        require(oracle.sourceGeneration == scope.source.id && oracle.sourceLaneId == sourceLane.laneId &&
            oracle.sourceSession == sourceLane.session && oracle.sourceManifestSha256 == sourcePlan.native.manifest.sha256)
        val worklane = rawObject(bytes(original.worklane)); val tuios = rawObject(bytes(original.tuios))
        require(listOf(worklane, tuios).all { it["laneId"] == JsonPrimitive(sourceLane.laneId) &&
            it["session"] == JsonPrimitive(sourceLane.session) } && tuios["managedName"] == JsonPrimitive("worklane-pi"))
        val windows = worklane.getValue("windowIds").jsonArray.map { it.jsonPrimitive.content }
        val pane = tuios.getValue("windowId").jsonPrimitive.content
        val conversation = tuios.getValue("savedAgentSessionId").jsonPrimitive.content
        val sourceRuntime = ManagedLaneRuntime.real(sourceRoot, sourcePlan)
        val sourceOwnerRecord = verifyStoppedOwnerRecord(scope, captureId)
        val (sourceReadback, sourceCid) = sourceRuntime.stoppedSavedRestoreSource()
        require(listOf(worklane, tuios).all { it["containerId"] == JsonPrimitive(sourceCid) }) {
            "Stopped source is not the physical container observed by both original INSTALL cases"
        }
        val sourceHome = sourceRoot.resolve("managed/home")
        val targetHome = root.resolve("managed/home")
        require(Path.of(sourceReadback.sourceManagedHome) == sourceHome && sourceHome.toRealPath() == sourceHome &&
            targetHome.toRealPath() == targetHome && !targetHome.startsWith(sourceHome) && !sourceHome.startsWith(targetHome))
        val sourceState = ManagedSavedState.read(ManagedSavedState.path(sourceHome, sourceLane.session))
        val importedPath = ManagedSavedState.path(targetHome, sourceLane.session)
        val targetPath = ManagedSavedState.path(targetHome, lane.session)
        require(ManagedSavedState.read(importedPath).contentEquals(sourceState) && Files.notExists(targetPath, NOFOLLOW_LINKS))
        Files.list(importedPath.parent).use { entries ->
            require(entries.filter { it.fileName.toString().endsWith(".json") }.toList() == listOf(importedPath)) {
                "Saved fixture contains a foreign or already projected session"
            }
        }
        requireSafeHome(targetHome)
        val targetConfig = targetHome.resolve(".config/tuios/config.toml")
        val sourceConfig = sourceHome.resolve(".config/tuios/config.toml")
        val savedConfig = if (Files.notExists(targetConfig, NOFOLLOW_LINKS)) {
            require(Files.notExists(sourceConfig, NOFOLLOW_LINKS)); null
        } else ManagedSavedState.read(targetConfig).also {
            require(ManagedSavedState.read(sourceConfig).contentEquals(it))
        }
        val projected = ManagedSavedState.project(sourceState, sourceLane.session, lane.session, windows, pane, conversation)
        val backend = ManagedLaneRuntime.real(root, plan).savedRestoreBackend()
        val physical = root.resolve("managed/worklane")
        val dispatch = backend.savedRestoreDispatch()
        dispatch.requireSupported() // worklane/podman/storage pins verified before each invocation
        backend.requireSavedRestoreVacant(lane, physical)
        val intent = ManagedSavedRestoreIntent(scope.source, scope.target, captureId, scope.quiescence.sha256,
            scope.listener.sourceStoppedProofSha256, scope.readiness.sha256, ReleaseLocks.sha256(resultBytes), imported.oracleSha256,
            original.tuios.sha256, original.worklane.sha256, sourceLane.laneId, sourceCid, sourceLane.session, lane.laneId,
            lane.session, sourceHome.toString(), targetHome.toString(), plan.native.manifest.sha256, plan.native.worklane.sha256,
            ReleaseLocks.sha256(sourceState), ReleaseLocks.sha256(projected), windows, pane, conversation,
            suppressedTuiosConfigSha256 = savedConfig?.let(ReleaseLocks::sha256), sourceOwnerRecordSha256 = sourceOwnerRecord)
        val intentBytes = json.encodeToString(intent).encodeToByteArray()
        ReleasePrivateFiles.save(intentPath, intentBytes)
        // Preserve the original imported bytes outside the daemon's scan. Neither source nor capture is rewritten.
        ReleasePrivateFiles.save(root.resolve("$BASE_NAME.original-state.json"), sourceState)
        Files.delete(importedPath)
        if (savedConfig != null) {
            // Captured daemon configuration can set launch behavior. Preserve it without executing it.
            ReleasePrivateFiles.save(root.resolve("$BASE_NAME.original-tuios-config.toml"), savedConfig)
            Files.delete(targetConfig)
            ReleasePrivateFiles.sync(targetConfig.parent)
        }
        java.nio.channels.FileChannel.open(targetPath,
            setOf(java.nio.file.StandardOpenOption.CREATE_NEW, java.nio.file.StandardOpenOption.WRITE, NOFOLLOW_LINKS),
            java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"))).use { output ->
            val buffer = java.nio.ByteBuffer.wrap(projected)
            while (buffer.hasRemaining()) output.write(buffer)
            output.force(true)
        }
        ReleasePrivateFiles.sync(targetPath.parent)
        dispatch.prepare(lane, intent.targetStateSha256)
        val physicalIdentity = backend.savedRestoreContainer(lane, physical, false, sourceCid)
        val (cid, configHash) = physicalIdentity
        val coldBytes = json.encodeToString(ManagedSavedRestoreCold(ReleaseLocks.sha256(intentBytes), cid, configHash)).encodeToByteArray()
        ReleasePrivateFiles.save(coldPath, coldBytes)
        requireNoFreshStart(root)
        require(verifyStoppedOwnerRecord(scope, captureId) == intent.sourceOwnerRecordSha256)
        require(sourceRuntime.stoppedSavedRestoreSource() == (sourceReadback to sourceCid) &&
            backend.savedRestoreContainer(lane, physical, false, sourceCid) == physicalIdentity)
        backend.requireSavedRestoreNeverStarted(cid)
        val observed = dispatch.start(lane, cid, intent)
        require(backend.savedRestoreContainer(lane, physical, true, sourceCid) == physicalIdentity)
        return ManagedSavedRestoreResult(ReleaseLocks.sha256(intentBytes), ReleaseLocks.sha256(coldBytes), cid, observed).also {
            ReleasePrivateFiles.save(resultPath, json.encodeToString(it).encodeToByteArray())
        }
    }

    /** The retained owner must settle this lane before releasing the source/target cohort.
     * A missing cold receipt is uncertain custody, not authority to stop an arbitrary container. */
    fun fence(scope: RestoredOwnerScope): ManagedSavedRestoreFence {
        val bundle = sealed(scope.target)
        val root = GenerationRuntime.BASE.resolve(scope.target.id)
        ManagedSavedRestoreCaseProjection.requireDeferred(root, requireNotNull(scope.managedSavedRestore), scope.target)
        val plan = requireNotNull(bundle.request.managedLanes).also { it.validate(scope.target.id) }
        val lane = plan.lanes.first()
        requireNoFreshStart(root)
        val bytes = ReleasePrivateFiles.read(root.resolve("$BASE_NAME.intent.json"), 1048576)
        val hash = ReleaseLocks.sha256(bytes)
        val intent = json.decodeFromString<ManagedSavedRestoreIntent>(bytes.decodeToString(throwOnInvalidSequence = true))
        require(intent.source == scope.source && intent.target == scope.target && intent.quiescenceSha256 == scope.quiescence.sha256 &&
            intent.targetLaneId == lane.laneId && intent.targetSession == lane.session && intent.worklaneSha256 == plan.native.worklane.sha256)
        require(verifyStoppedOwnerRecord(scope, intent.captureId) == intent.sourceOwnerRecordSha256)
        val coldBytes = ReleasePrivateFiles.read(root.resolve("$BASE_NAME.cold.result.json"), 1048576)
        val cold = json.decodeFromString<ManagedSavedRestoreCold>(coldBytes.decodeToString(throwOnInvalidSequence = true))
        require(cold.intentSha256 == hash)
        val backend = ManagedLaneRuntime.real(root, plan).savedRestoreBackend()
        val physical = root.resolve("managed/worklane")
        val physicalIdentity = backend.savedRestoreContainer(lane, physical, null, intent.sourceContainerId)
        val (cid, configHash) = physicalIdentity
        require(cid == cold.targetContainerId && configHash == cold.targetConfigSha256)
        val pin = ReleaseLocks.sha256(coldBytes)
        ReleasePrivateFiles.save(root.resolve("$BASE_NAME.fence.intent.json"), coldBytes)
        if (backend.savedRestoreContainerRunning(cid)) backend.stopSavedRestoreContainer(cid)
        require(backend.savedRestoreContainer(lane, physical, false, intent.sourceContainerId) == physicalIdentity)
        return ManagedSavedRestoreFence(hash, pin, cid).also {
            ReleasePrivateFiles.save(root.resolve("$BASE_NAME.fence.result.json"), json.encodeToString(it).encodeToByteArray())
        }
    }
}

@Serializable internal data class ManagedSavedRestoreFence(val intentSha256: String, val coldResultSha256: String, val stoppedContainerId: String)
@Serializable internal data class ManagedSavedRestoreCold(val intentSha256: String, val targetContainerId: String,
    val targetConfigSha256: String)

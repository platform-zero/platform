package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

@Serializable internal data class PortableOwnerPredecessor(val episodeId: String, val terminalSha256: String)
@Serializable internal data class PortableOwnerEpisode(val schemaVersion: Int = 1, val episodeId: String,
    val ordinal: Int, val binding: PortableRunBinding, val bundleSha256: String, val ownerPid: Long,
    val ownerStartTicks: Long, val predecessor: PortableOwnerPredecessor? = null, val recovered: Boolean = false)
@Serializable internal data class PortableOwnerReady(val schemaVersion: Int = 1, val episode: PortableOwnerEpisode,
    val stageSha256: String, val acknowledgements: Map<String, String>)
@Serializable internal data class PortableOwnerTerminal(val schemaVersion: Int = 1, val episode: PortableOwnerEpisode,
    val readySha256: String, val fenceId: String, val stoppedCids: Map<String, String>,
    val terminalEvidence: Map<String, String>)

internal class PortableRetainedHooks(
    val beforeProcessStart: (RuntimeProcess) -> Unit,
    val afterPrincipalBaoReadiness: (FragmentPhase) -> Unit,
    val afterMainReady: () -> Unit,
    val beforeStop: () -> Unit,
    val beforeProcessStop: ((RuntimeProcess, String, Map<String, QuadletStopResult>) -> Unit)? = null,
    val afterProcessStop: ((RuntimeProcess, QuadletStopResult) -> Unit)? = null)

/** Per-run append-only owner journal. The first episode preserves J's artifact paths;
 * later episodes address independent directories, never substitute files in the original. */
/** Preserve an auxiliary failure, but still attempt the original graph STOP and fence
 * under the same owner. Neither failure is eligible for a normal terminal receipt. */
internal fun <T> stopPortableGraphAfterAuxiliaries(stopAuxiliaries: () -> Unit, stopAndFenceGraph: () -> T): T {
    val auxiliaryFailure = try { stopAuxiliaries(); null } catch (failure: Exception) {
        if (failure is InterruptedException || Thread.currentThread().isInterrupted) throw failure
        failure
    }
    val graph = try { stopAndFenceGraph() } catch (failure: Exception) {
        if (auxiliaryFailure != null && auxiliaryFailure !== failure) failure.addSuppressed(auxiliaryFailure)
        throw failure
    }
    if (auxiliaryFailure != null) throw auxiliaryFailure
    return graph
}

internal object PortableOwnerEpisodes {
    internal val json = Json { encodeDefaults = true }
    private val id = Regex("e-[a-f0-9]{12}")
    private val name = Regex("[0-9]{4}-e-[a-f0-9]{12}")
    private val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    internal data class Entry(val directory: Path, val episode: PortableOwnerEpisode) {
        fun effects(root: Path): Path = if (episode.ordinal == 1 && !episode.recovered) root else directory
    }
    fun list(root: Path): List<Entry> {
        val dir = root.resolve("portable-owner-episodes")
        if (Files.notExists(dir, NOFOLLOW_LINKS)) return emptyList()
        ReleasePrivateFiles.directory(dir)
        val entries = Files.list(dir).use { paths -> paths.limit(65).sorted().toList() }
        require(entries.size <= 64)
        return entries.mapIndexed { index, path ->
            require(name.matches(path.fileName.toString()))
            val episode = read<PortableOwnerEpisode>(path.resolve("owner.intent.json"))
            require(episode.schemaVersion == 1 && episode.ordinal == index + 1 && id.matches(episode.episodeId) &&
                path.fileName.toString() == "%04d-%s".format(index + 1, episode.episodeId) &&
                episode.ownerPid > 1 && episode.ownerStartTicks > 0 && (index == 0) == (episode.predecessor == null))
            if (index > 0) {
                val previous = entries[index - 1]
                val prior = Entry(previous, read(previous.resolve("owner.intent.json")))
                require(prior.episode.binding == episode.binding && prior.episode.bundleSha256 == episode.bundleSha256 && prior.episode.recovered == episode.recovered &&
                    episode.predecessor == predecessor(prior)) { "Portable episode does not cite the original prior terminal" }
            }
            Entry(path, episode)
        }.also { require(it.map { entry -> entry.episode.episodeId }.distinct().size == it.size) }
    }
    fun current(root: Path): Entry = requireNotNull(list(root).lastOrNull()) { "No original portable owner episode" }
    fun effectRoot(root: Path, portable: Boolean): Path = if (portable) current(root).effects(root) else root
    fun path(root: Path, stem: String, member: String, process: String, portable: Boolean): Path {
        val old = NotebookEpisodePaths.path(root, stem, member, process)
        return if (portable) effectRoot(root, true).resolve(old.fileName) else old
    }
    fun begin(root: Path, episode: PortableOwnerEpisode): Entry {
        require(id.matches(episode.episodeId))
        val existing = list(root)
        val prior = existing.lastOrNull()
        require(episode.ordinal == existing.size + 1 && episode.ordinal <= 64 &&
            episode.ownerPid > 1 && episode.ownerStartTicks > 0 &&
            existing.none { it.episode.episodeId == episode.episodeId } &&
            (if (prior == null) episode.predecessor == null else episode.binding == prior.episode.binding &&
                episode.bundleSha256 == prior.episode.bundleSha256 && episode.recovered == prior.episode.recovered && episode.predecessor == predecessor(prior)))
        val dir = root.resolve("portable-owner-episodes")
        if (Files.notExists(dir, NOFOLLOW_LINKS)) {
            Files.createDirectory(dir, mode)
            ReleasePrivateFiles.sync(root)
        }
        val path = Files.createDirectory(dir.resolve("%04d-%s".format(episode.ordinal, episode.episodeId)), mode)
        ReleasePrivateFiles.sync(dir)
        save(path.resolve("owner.intent.json"), episode)
        return current(root)
    }
    /** Process reads during afterMainReady need this acknowledgement, not whole-stack ready.json. */
    fun requireMemberReadiness(entry: Entry, root: Path, member: String, process: String, launch: QuadletLaunchResult,
        requireServing: () -> Unit): QuadletMemberStart {
        require(Files.notExists(entry.directory.resolve("stop.intent.json"), NOFOLLOW_LINKS))
        val ack = read<QuadletMemberStart>(entry.effects(root).resolve("quadlet-member-$member-$process.result.json"), 8192)
        require(ack.schemaVersion == 1 && ack.bundleSha256 == entry.episode.bundleSha256 && ack.member == member &&
            ack.process == process && ack.containerId == launch.containerId &&
            ack.status == RuntimeStatus(process, "running", null))
        requireServing()
        require(Files.notExists(entry.directory.resolve("stop.intent.json"), NOFOLLOW_LINKS))
        return ack
    }

    fun writeReady(entry: Entry, ready: PortableOwnerReady) {
        require(ready.episode == entry.episode && ready.acknowledgements.isNotEmpty() &&
            Files.notExists(entry.directory.resolve("failure.observation.json"), NOFOLLOW_LINKS))
        save(entry.directory.resolve("ready.json"), ready)
    }
    fun reserveStop(entry: Entry, ready: PortableOwnerReady) {
        require(ready.episode == entry.episode && ready == read<PortableOwnerReady>(entry.directory.resolve("ready.json")) &&
            Files.notExists(entry.directory.resolve("failure.observation.json"), NOFOLLOW_LINKS))
        save(entry.directory.resolve("stop.intent.json"), ready)
    }
    fun writeTerminal(entry: Entry, terminal: PortableOwnerTerminal) {
        checkTerminal(entry, terminal)
        save(entry.directory.resolve("terminal.json"), terminal)
    }
    private fun checkTerminal(entry: Entry, terminal: PortableOwnerTerminal) {
        val readyPath = entry.directory.resolve("ready.json")
        val ready = read<PortableOwnerReady>(readyPath)
        val stop = read<PortableOwnerReady>(entry.directory.resolve("stop.intent.json"))
        require(terminal.schemaVersion == 1 && terminal.episode == entry.episode && ready.episode == entry.episode &&
            stop == ready && terminal.readySha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(readyPath)) &&
            terminal.stoppedCids.keys == terminal.terminalEvidence.keys && terminal.stoppedCids.keys == ready.acknowledgements.keys &&
            terminal.stoppedCids.values.distinct().size == terminal.stoppedCids.size &&
            terminal.stoppedCids.values.all(PortableInstallContract.digest::matches) &&
            terminal.terminalEvidence.values.all(PortableInstallContract.digest::matches) &&
            Files.notExists(entry.directory.resolve("failure.observation.json"), NOFOLLOW_LINKS))
    }
    fun predecessor(entry: Entry): PortableOwnerPredecessor {
        val file = entry.directory.resolve("terminal.json")
        checkTerminal(entry, read(file))
        return PortableOwnerPredecessor(entry.episode.episodeId, ReleaseLocks.sha256(ReleasePrivateFiles.read(file)))
    }

    inline fun <reified T> read(path: Path, bound: Int = 1048576): T {
        val bytes = ReleasePrivateFiles.read(path, bound)
        return json.decodeFromString<T>(bytes.decodeToString(throwOnInvalidSequence = true)).also {
            require(json.encodeToString(it).encodeToByteArray().contentEquals(bytes)) { "Foreign portable episode record" }
        }
    }
    inline fun <reified T> save(path: Path, value: T) = ReleasePrivateFiles.save(path, json.encodeToString(value).encodeToByteArray())
}

/** The lead owns the foreground mailbox and lock acquisition. This object never takes
 * the role of a detached owner, nor grants a second try after a missing original ACK. */
internal class PortableRetainedLifecycle private constructor(private val host: PortableHostRuntime,
    private val selected: PortableOwnedInstall?, private val bundle: GenerationBundle, private val expected: String,
    private val verifyBoundBundle: (GenerationBundle) -> Unit, private val requirePreparedSources: () -> Unit,
    private val recovered: Boolean, private val joinedNative: PortableJoinedOwnerNative? = null) {
    private val root = host.generationRoot
    private val pin = bundle.members.single()
    private val spec = pin.spec
    private val cmd = PortableOwnerCommands(host)
    private val reader = PortableOwnerReadback(host)
    private var notebook: NotebookParentActuator? = null
    private var socket: NotebookParentControlSocket? = null
    private fun current(id: String): PortableOwnerEpisodes.Entry = PortableOwnerEpisodes.current(root).also {
        require(it.episode.episodeId == id && it.episode.binding == host.context.binding &&
            it.episode.bundleSha256 == expected && it.episode.recovered == recovered)
    }
    private fun owned(entry: PortableOwnerEpisodes.Entry) {
        host.requireOwner()
        require(entry.episode.ownerPid == ProcessHandle.current().pid()) { "Only the original portable owner thread may proceed" }
        host.requireOwnerLocks(entry.episode.ownerPid, entry.episode.ownerStartTicks)
    }
    private fun stage(hooks: PortableRetainedHooks, before: (RuntimeProcess) -> Unit = hooks.beforeProcessStart) =
        if (joinedNative == null) RuntimeQuadletOwnerStage.portable(requireNotNull(selected), bundle, before,
            hooks.afterPrincipalBaoReadiness, verifyBoundBundle)
        else RuntimeQuadletOwnerStage.detachedFixture(host, bundle, before, hooks.afterPrincipalBaoReadiness, verifyBoundBundle, joinedNative)

    companion object {
        fun open(selected: PortableOwnedInstall, bundle: GenerationBundle, bundleSha256: String): PortableRetainedLifecycle {
            require(bundle.recoverySourceKopia == null)
            requireSealed(selected.host, bundle, bundleSha256)
            selected.requireCompletedPreparation(bundle, bundleSha256)
            return PortableRetainedLifecycle(selected.host, selected, bundle, bundleSha256, selected::requireBoundBundle,
                { selected.requirePreparedSources(bundle) }, recovered = false)
        }

        /** Parser harness only: consume its actual sealed detached preparation; never a CLI selector. */
        internal fun openDetachedFixture(host: PortableHostRuntime, bundle: GenerationBundle, bundleSha256: String,
            verifyPreparedBundle: (GenerationBundle, String) -> Unit, native: PortableJoinedOwnerNative): PortableRetainedLifecycle {
            require(host.context.detachedFixture && bundle.recoverySourceKopia == null && bundle.recoverySourceArchiveSha256 == null &&
                bundle.ownedUpdate == null && bundle.request.workingBudget == null &&
                !NotebookSelectedGraph.selected(host.generationRoot, bundle.members.single().spec))
            val verify = { actual: GenerationBundle ->
                requireSealed(host, actual, bundleSha256)
                verifyPreparedBundle(actual, bundleSha256)
            }
            verify(bundle)
            return PortableRetainedLifecycle(host, null, bundle, bundleSha256, verify, { verify(bundle) },
                recovered = false, joinedNative = native)
        }

        /** Use a real authenticated import verifier. It must remain verifiable after the original
         * restore fence is consumed, since the separately reopened unit helpers use it too. */
        fun openRecovered(selected: PortableOwnedInstall, bundle: GenerationBundle, bundleSha256: String,
            verifyImportedBundle: (GenerationBundle) -> Unit): PortableRetainedLifecycle {
            val source = requireNotNull(bundle.recoverySourceKopia)
            require(bundle.ownership == null && source.generation != bundle.request.id &&
                bundle.members.single().spec.processes.none { it.oneShot })
            requireSealed(selected.host, bundle, bundleSha256)
            verifyImportedBundle(bundle)
            return PortableRetainedLifecycle(selected.host, selected, bundle, bundleSha256, verifyImportedBundle,
                { verifyImportedBundle(bundle) }, recovered = true)
        }

        private fun requireSealed(host: PortableHostRuntime, bundle: GenerationBundle, bundleSha256: String) {
            host.requireOwner()
            host.requireOwnerLocks()
            val bytes = ReleasePrivateFiles.read(host.generationRoot.resolve("bundle.json"))
            require(bundle.request.id == host.context.generation && bundle.request.portable == host.context.binding &&
                ReleaseLocks.sha256(bytes) == bundleSha256 &&
                Json.decodeFromString<GenerationBundle>(bytes.decodeToString(throwOnInvalidSequence = true)) == bundle)
            host.requireMember(bundle.members.single().spec)
        }
    }

    fun predecessor(episodeId: String): PortableOwnerPredecessor {
        val proof = requireQuiescent(episodeId)
        val entry = current(episodeId)
        return PortableOwnerEpisodes.predecessor(entry).also { require(it.episodeId == proof.episode.episodeId) }
    }

    fun start(episodeId: String, predecessor: PortableOwnerPredecessor?, hooks: PortableRetainedHooks): PortableOwnerReady {
        host.requireOwnerLocks()
        PrivateNetworkRetirement.requireActivationAllowed(root)
        val previous = PortableOwnerEpisodes.list(root).lastOrNull()
        val restoreFence = if (recovered && previous == null) restoredFence() else null
        val terminal = if (previous == null) {
            require(predecessor == null && (restoreFence != null ||
                Files.notExists(root.resolve("stage.intent.json"), NOFOLLOW_LINKS) &&
                RuntimeMaintenance.read(host.memberRoot, pin.runtimeFingerprint) == null))
            null
        } else {
            val prior = requireQuiescent(previous.episode.episodeId)
            require(predecessor == PortableOwnerEpisodes.predecessor(previous))
            prior
        }
        requirePreparedSources()
        val pid = ProcessHandle.current().pid()
        val entry = PortableOwnerEpisodes.begin(root, PortableOwnerEpisode(episodeId = episodeId,
            ordinal = (previous?.episode?.ordinal ?: 0) + 1, binding = host.context.binding, bundleSha256 = expected,
            ownerPid = pid, ownerStartTicks = QuadletNativeLockProof.startTicks(pid), predecessor = predecessor, recovered = recovered))
        val effects = entry.effects(root)
        try {
            PortableOwnerEpisodes.save(effects.resolve("stage.intent.json"), GenerationIntent("stage", expected))
            if (terminal != null) prepareRestart(entry, terminal)
            if (restoreFence != null) {
                owned(entry)
                require(restoredFence() == restoreFence)
                PortableOwnerEpisodes.save(entry.directory.resolve("restore-fence-release.intent.json"), restoreFence)
                RuntimeMaintenance.remove(host.memberRoot, pin.runtimeFingerprint, restoreFence.id)
                PortableOwnerEpisodes.save(entry.directory.resolve("restore-fence-release.result.json"), restoreFence.id)
            }
            val owner = stage(hooks) { p ->
                hooks.beforeProcessStart(p)
                if (p.id == "hub-controller" && NotebookSelectedGraph.selected(root, spec)) {
                    val actor = requireNotNull(notebook)
                    if (terminal == null) actor.retireOriginals()
                    socket = NotebookParentControlSocket.portable(host, pin.inputHashes.getValue("jupyterhub-hub-settings.json"), actor)
                        .also { it.start() }
                }
            }
            if (NotebookSelectedGraph.selected(root, spec)) notebook = NotebookParentActuator.portable(requireNotNull(selected), bundle, pin,
                expected, owner, verifyBoundBundle)
            val statuses = owner.stage(bundle, expected, pin)
            require(statuses.map { it.id }.toSet() == spec.processes.map { it.id }.toSet())
            PortableOwnerEpisodes.save(effects.resolve("${spec.name}.stage.result.json"), statuses)
            // Whole stack is not Ready merely because the main graph has a CID for each service.
            hooks.afterMainReady()
            owned(entry)
            val outcome = effects.resolve("stage.result.json")
            PortableOwnerEpisodes.save(outcome, GenerationOutcome("stage", expected, true))
            return PortableOwnerReady(episode = entry.episode,
                stageSha256 = ReleaseLocks.sha256(ReleasePrivateFiles.read(outcome)), acknowledgements = startEvidence(entry))
                .also { PortableOwnerEpisodes.writeReady(entry, it) }
        } catch (failure: Exception) {
            fenceFailure(entry, failure)
            throw failure
        }
    }

    private fun restoredFence(): MaintenanceFence {
        val imported = PortableOwnerEpisodes.read<GenerationOutcome>(root.resolve("import.result.json"))
        val source = PortableOwnerEpisodes.read<KopiaSnapshotReceipt>(root.resolve("recovery.source.json"))
        val intent = PortableOwnerEpisodes.read<GenerationIntent>(root.resolve("stage.intent.json"))
        val fence = requireNotNull(RuntimeMaintenance.read(host.memberRoot, pin.runtimeFingerprint))
        require(source == bundle.recoverySourceKopia && intent.action == "restore-import" && intent.bundleSha256 == expected &&
            imported.action == "restore-import" && imported.passed && imported.bundleSha256 == expected &&
            imported.fences == mapOf(spec.name to fence.id) && fence.reason == "restore")
        return fence
    }

    private fun fenceFailure(entry: PortableOwnerEpisodes.Entry, failure: Exception) {
        val interrupted = Thread.interrupted() || failure is InterruptedException
        try { socket?.close() } catch (e: Exception) { failure.addSuppressed(e) }
        socket = null
        try {
            owned(entry)
            RuntimeMaintenance.create(host.memberRoot, pin.runtimeFingerprint, "update", null)
            PortableOwnerEpisodes.save(entry.directory.resolve("failure.observation.json"), failure.javaClass.simpleName)
        } catch (e: Exception) { failure.addSuppressed(e) }
        finally { if (interrupted) Thread.currentThread().interrupt() }
    }

    fun serve(episodeId: String, predecessor: PortableOwnerPredecessor?, hooks: PortableRetainedHooks,
        whileServing: (PortableOwnerReady) -> Unit, afterTerminal: (PortableOwnerTerminal) -> Unit): PortableOwnerTerminal {
        val ready = start(episodeId, predecessor, hooks)
        try { whileServing(ready) } catch (failure: Exception) {
            fenceFailure(current(episodeId), failure)
            throw failure
        }
        return stop(episodeId, hooks).also(afterTerminal)
    }

    private fun notebookTemplate(p: RuntimeProcess): Boolean =
        p.id in setOf("alice", "bob") && NotebookSelectedGraph.selected(root, spec)

    private fun startEvidence(entry: PortableOwnerEpisodes.Entry): Map<String, String> = spec.processes.associate { p ->
        val effects = if (p.oneShot) root else if (notebookTemplate(p))
            PortableOwnerEpisodes.list(root).first().effects(root) else entry.effects(root)
        val start = effects.resolve("quadlet-member-${spec.name}-${p.id}.result.json")
        val data = ReleasePrivateFiles.read(start, 8192)
        val ack = PortableOwnerEpisodes.json.decodeFromString<QuadletMemberStart>(data.decodeToString(throwOnInvalidSequence = true))
        require(ack.schemaVersion == 1 && ack.bundleSha256 == expected && ack.member == spec.name && ack.process == p.id &&
            ack.status.id == p.id && (if (p.oneShot) ack.status == RuntimeStatus(p.id, "completed", 0)
                else ack.status == RuntimeStatus(p.id, "running", null)))
        p.id to ReleaseLocks.sha256(data)
    }

    fun originalLaunch(episodeId: String, process: RuntimeProcess): QuadletLaunchResult {
        val entry = current(episodeId)
        require(process in spec.processes)
        val path = if (process.oneShot) root.resolve("quadlet-launch-${spec.name}-${process.id}.result.json") else
            PortableOwnerEpisodes.path(root, "quadlet-launch-${spec.name}-${process.id}.result", spec.name, process.id, true)
        return PortableOwnerEpisodes.read<QuadletLaunchResult>(path, 8192).also {
            requireOriginalPortableLaunch(host, spec, process, it, pin.runtimeFingerprint)
            require(entry.episode == current(episodeId).episode)
        }
    }

    private fun readyRecord(entry: PortableOwnerEpisodes.Entry): PortableOwnerReady =
        PortableOwnerEpisodes.read<PortableOwnerReady>(entry.directory.resolve("ready.json")).also {
            require(it.schemaVersion == 1 && it.episode == entry.episode && it.acknowledgements == startEvidence(entry) &&
                it.stageSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(entry.effects(root).resolve("stage.result.json"))))
        }

    /** Early Caddy/Bao hook: prove one already acknowledged daemon without requiring whole READY. */
    fun requireProcessReady(episodeId: String, process: RuntimeProcess): QuadletMemberStart {
        val entry = current(episodeId)
        host.requireOwnerLocks(entry.episode.ownerPid, entry.episode.ownerStartTicks)
        require(process in spec.processes && !process.oneShot && !notebookTemplate(process) &&
            Files.notExists(entry.directory.resolve("stop.intent.json"), NOFOLLOW_LINKS) &&
            RuntimeMaintenance.read(host.memberRoot, pin.runtimeFingerprint) == null)
        val launch = originalLaunch(episodeId, process)
        return PortableOwnerEpisodes.requireMemberReadiness(entry, root, spec.name, process.id, launch) {
            if (joinedNative == null) reader.requireServing(spec, process, launch, pin.runtimeFingerprint)
            else joinedNative.requireServing(spec, process, launch, pin.runtimeFingerprint)
            host.requireOwnerLocks(entry.episode.ownerPid, entry.episode.ownerStartTicks)
            require(RuntimeMaintenance.read(host.memberRoot, pin.runtimeFingerprint) == null)
        }
    }

    fun requireReady(episodeId: String): PortableOwnerReady {
        val entry = current(episodeId)
        host.requireOwnerLocks(entry.episode.ownerPid, entry.episode.ownerStartTicks)
        require(Files.notExists(entry.directory.resolve("stop.intent.json"), NOFOLLOW_LINKS) &&
            RuntimeMaintenance.read(host.memberRoot, pin.runtimeFingerprint) == null)
        val ready = readyRecord(entry)
        for (p in spec.processes.filterNot { it.oneShot || notebookTemplate(it) }) requireProcessReady(episodeId, p)
        host.requireOwnerLocks(entry.episode.ownerPid, entry.episode.ownerStartTicks)
        return ready
    }

    fun stop(episodeId: String, hooks: PortableRetainedHooks): PortableOwnerTerminal {
        val entry = current(episodeId)
        owned(entry)
        val ready = readyRecord(entry)
        val readySha = ReleaseLocks.sha256(ReleasePrivateFiles.read(entry.directory.resolve("ready.json")))
        PortableOwnerEpisodes.reserveStop(entry, ready)
        try {
            socket?.close()
            socket = null
            notebook?.retireForShutdown()
            val (stopped, fence) = stopPortableGraphAfterAuxiliaries(hooks.beforeStop) {
                // The durable STOP reservation already blocks new notebook/case admission.
                // Do not fence live helpers until their original reverse StopUnit attempts.
                owned(entry)
                val stopped = stage(hooks).stop(bundle, expected, pin,
                    beforeProcessStop = hooks.beforeProcessStop, afterProcessStop = hooks.afterProcessStop)
                owned(entry)
                stopped to RuntimeMaintenance.create(host.memberRoot, pin.runtimeFingerprint, "update", null)
            }
            val evidence = terminalEvidence(entry, stopped)
            owned(entry)
            return PortableOwnerTerminal(episode = entry.episode, readySha256 = readySha, fenceId = fence.id,
                stoppedCids = stopped.toSortedMap(), terminalEvidence = evidence).also {
                PortableOwnerEpisodes.writeTerminal(entry, it)
            }
        } catch (failure: Exception) {
            fenceFailure(entry, failure)
            throw failure
        }
    }

    fun requireQuiescent(episodeId: String): PortableOwnerTerminal {
        host.requireOwnerLocks()
        val entry = current(episodeId)
        PortableOwnerEpisodes.predecessor(entry) // Require the complete immutable START → STOP chain.
        val proof = PortableOwnerEpisodes.read<PortableOwnerTerminal>(entry.directory.resolve("terminal.json"))
        val ready = readyRecord(entry)
        require(PortableOwnerEpisodes.read<PortableOwnerReady>(entry.directory.resolve("stop.intent.json")) == ready)
        require(proof.schemaVersion == 1 && proof.episode == entry.episode &&
            proof.readySha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(entry.directory.resolve("ready.json"))) &&
            RuntimeMaintenance.read(host.memberRoot, pin.runtimeFingerprint)?.id == proof.fenceId &&
            proof.terminalEvidence == terminalEvidence(entry, proof.stoppedCids))
        host.requireOwnerLocks()
        return proof
    }

    private fun terminalEvidence(entry: PortableOwnerEpisodes.Entry, stopped: Map<String, String>): Map<String, String> {
        require(stopped.keys == spec.processes.map { it.id }.toSet() && stopped.values.toSet().size == stopped.size)
        return spec.processes.associate { p ->
            val cid = stopped.getValue(p.id)
            val digest = if (notebookTemplate(p)) {
                val proof = NotebookParentActuator.portableTerminal(host, spec, p, cid)
                requireTerminalUnit(p)
                proof
            } else {
                val effects = if (p.oneShot) root else entry.effects(root)
                val ackPath = effects.resolve("quadlet-stop-${spec.name}-${p.id}.result.json")
                val intentPath = effects.resolve("quadlet-stop-${spec.name}-${p.id}.intent.json")
                val ack = PortableOwnerEpisodes.read<QuadletStopResult>(ackPath, 8192)
                val launch = originalLaunch(entry.episode.episodeId, p)
                require(ack.schemaVersion == 1 && ack.stopped && ack.containerId == cid && cid == launch.containerId &&
                    ack.intentSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(intentPath, 8192)))
                requireTerminalUnit(p)
                observeStopped(p, cid)
                if (p.oneShot) {
                    val ledger = RuntimeQuadletInitializer(root, spec, pin.runtimeFingerprint, host.context.memberBase, host)
                    require(ledger.completed(p.id))
                    val init = PortableOwnerEpisodes.read<QuadletInitializerResult>(root.resolve("quadlet-${p.id}.result.json"), 4096)
                    require(init.containerId == cid && init.observedImageId == p.imageId && init.exitCode == 0 && init.stopped)
                }
                ReleaseLocks.sha256(ReleasePrivateFiles.read(ackPath, 8192))
            }
            p.id to digest
        }.also {
            val census = RuntimeCapacityCensus { store -> joinedNative?.store ?: store.readbackCommands(host) }
            val observed = census.snapshot(spec.store)
            require(census.quiescent(listOf(RuntimeCapacityCensus.Member(spec, pin.runtimeFingerprint)), observed) &&
                observed.filter { it.member == spec.name }.all { row -> row.state == "exited" &&
                    spec.processes.any { p -> row.name == "p0v3-live-${spec.name}-${p.id}" && stopped[p.id] == row.cid } })
        }
    }

    private fun requireTerminalUnit(p: RuntimeProcess) {
        if (joinedNative == null) cmd.requireTerminalUnit(spec, p) else joinedNative.requireTerminalUnit(spec, p)
    }

    private fun observeStopped(p: RuntimeProcess, cid: String) {
        val reply = joinedNative?.store?.run(listOf("container", "inspect", "p0v3-live-${spec.name}-${p.id}"))
            ?: cmd.inspect(spec, p).run()
        require(reply.exitCode == 0)
        val obj = Json.parseToJsonElement(reply.output).jsonArray.single().jsonObject
        val cfg = obj.getValue("Config").jsonObject
        val labels = cfg.getValue("Labels").jsonObject
        val state = obj.getValue("State").jsonObject
        require(obj.getValue("Id").jsonPrimitive.content == cid &&
            obj.getValue("Name").jsonPrimitive.content == "p0v3-live-${spec.name}-${p.id}" &&
            obj.getValue("Image").jsonPrimitive.content.removePrefix("sha256:") == p.imageId &&
            cfg.getValue("Image").jsonPrimitive.content == p.image &&
            labels.getValue("io.p0v3.private-deployment").jsonPrimitive.content == spec.name &&
            labels.getValue("io.p0v3.runtime-fingerprint").jsonPrimitive.content == pin.runtimeFingerprint &&
            state.getValue("Running").jsonPrimitive.content == "false" && state.getValue("Status").jsonPrimitive.content == "exited" &&
            state.getValue("Pid").jsonPrimitive.content == "0" && (!p.oneShot || state.getValue("ExitCode").jsonPrimitive.content == "0"))
    }

    private fun prepareRestart(entry: PortableOwnerEpisodes.Entry, prior: PortableOwnerTerminal) {
        for (p in spec.processes.filterNot { it.oneShot || notebookTemplate(it) }) {
            val cid = prior.stoppedCids.getValue(p.id)
            observeStopped(p, cid)
            requireTerminalUnit(p)
            val intent = entry.directory.resolve("retire-${p.id}.intent.json")
            PortableOwnerEpisodes.save(intent, cid)
            owned(entry)
            val args = listOf("container", "rm", cid)
            val result = joinedNative?.store?.run(args) ?: spec.store.selectedCommand(host, args).run(45, 4096)
            require(result.exitCode == 0) { "Original restart disposal outcome unavailable; keep fence" }
            val read = joinedNative?.store ?: spec.store.readbackCommands(host)
            require(read.run(listOf("container", "exists", "p0v3-live-${spec.name}-${p.id}")).exitCode == 1 &&
                read.run(listOf("container", "exists", cid)).exitCode == 1)
            PortableOwnerEpisodes.save(entry.directory.resolve("retire-${p.id}.result.json"),
                ReleaseLocks.sha256(ReleasePrivateFiles.read(intent)))
        }
        owned(entry)
        RuntimeMaintenance.remove(host.memberRoot, pin.runtimeFingerprint, prior.fenceId)
    }
}

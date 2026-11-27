package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString

@Serializable internal data class PortableMailboxIntent(val binding: PortableRunBinding, val bundleSha256: String,
    val episode: String, val predecessor: String?, val ownerPid: Long, val ownerStartTicks: Long,
    val schemaVersion: Int = 1)
@Serializable internal enum class PortableServingScope { PRIVATE_INSTALL, ISOLATED_RESTORE_CI_NONPOLLING }
@Serializable internal data class PortableEpisodeReady(val intentSha256: String, val proofSha256: String,
    val scope: PortableServingScope = PortableServingScope.PRIVATE_INSTALL)
@Serializable internal data class PortableEpisodeRequest(val intentSha256: String, val operation: String, val nonce: String)
@Serializable internal data class PortableEpisodeHealth(val requestSha256: String, val readySha256: String, val proofSha256: String,
    val scope: PortableServingScope = PortableServingScope.PRIVATE_INSTALL)
@Serializable private data class PortableEpisodeHealthFailure(val requestSha256: String, val readySha256: String, val type: String)
@Serializable internal data class PortableEpisodeStopIntent(val intentSha256: String, val requestSha256: String, val reason: String)
@Serializable internal data class PortableEpisodeTerminal(val intentSha256: String, val readySha256: String,
    val stopIntentSha256: String, val proofSha256: String)
@Serializable internal data class PortableEpisodeFailure(val intentSha256: String, val phase: String, val type: String)
@Serializable internal data class PortableCaseRequest(val ownerIntentSha256: String, val invocation: ActivationInput)
@Serializable internal data class PortableCaseResult(val requestSha256: String, val exitCode: Int?, val failureType: String? = null)

/** Local command/record protocol, not a source of native readiness. Only the held
 * foreground thread is given start/health/stop producers; a request is never an ACK. */
internal class PortableOwnerMailbox private constructor(private val generationRoot: Path,
    private val binding: PortableRunBinding, private val bundleSha256: String,
    private val proof: (Long, Long) -> Unit) {
    private val episodes = generationRoot.resolve("owner-episodes")

    companion object {
        private val id = Regex("e-[a-f0-9]{12}")
        private val healthId = Regex("h-[a-f0-9]{16}")
        private val sha = PortableInstallContract.digest
        private val wire = PortableInstallContract.json
        private val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        private fun digest(bytes: ByteArray) = ReleaseLocks.sha256(bytes)
        fun real(host: PortableHostRuntime,bundleSha256: String): PortableOwnerMailbox {
            host.requireOwner()
            val context = host.context
            require(!context.detachedFixture)
            return PortableOwnerMailbox(host.generationRoot,context.binding,bundleSha256) { pid,ticks ->
                host.requireOwnerLocks(pid,ticks)
                require(QuadletNativeLockProof.classifyForUid(pid,ticks,context.generationBase.resolve("generation.lock"),
                    context.dataRoot.resolve("rss-controller.lock"),host.ownerUid) == QuadletOwnerProof.VERIFIED) {
                    "Original portable owner lost RSS/generation exclusion"
                }
            }
        }
        /** No installed command can choose this adapter or pass a fixture proof result. */
        internal fun checkedFixture(root: Path, binding: PortableRunBinding, bundleSha256: String,
            proof: (Long, Long) -> Unit): PortableOwnerMailbox = PortableOwnerMailbox(root,binding,bundleSha256,proof)
    }

    init {
        ReleasePrivateFiles.directory(generationRoot)
        require(generationRoot.fileName.toString() == binding.generation && sha.matches(bundleSha256))
    }

    private fun dir(episode: String): Path {
        require(id.matches(episode)) { "Expected an explicit portable episode ID (e- plus 12 hex digits)" }
        return episodes.resolve(episode)
    }
    private fun ensure(path: Path) {
        if (Files.notExists(path,NOFOLLOW_LINKS)) {
            Files.createDirectory(path,mode)
            ReleasePrivateFiles.sync(path.parent)
        }
        ReleasePrivateFiles.directory(path)
    }
    private fun <T> inRecordExchange(path: Path, action: () -> T): T {
        val root = if (path.parent.fileName.toString() == "health") path.parent.parent else path.parent
        ReleasePrivateFiles.directory(root)
        return JvmNativeLockGate.with(root.resolve("control.lock")) { ReleasePrivateFiles.locked(root,action) }
    }
    private inline fun <reified T> read(path: Path): Pair<T,String> = inRecordExchange(path) {
        val bytes = ReleasePrivateFiles.read(path,8192)
        val decoded = wire.decodeFromString<T>(bytes.decodeToString(throwOnInvalidSequence = true))
        require(wire.encodeToString(decoded).encodeToByteArray().contentEquals(bytes)) { "Changed portable owner record encoding" }
        decoded to digest(bytes)
    }
    private inline fun <reified T> save(path: Path, record: T): String = inRecordExchange(path) {
        val encoded = wire.encodeToString(record).encodeToByteArray()
        ReleasePrivateFiles.save(path,encoded)
        digest(encoded)
    }

    private fun intent(episode: String): Pair<PortableMailboxIntent,String> = read<PortableMailboxIntent>(dir(episode).resolve("intent.json")).also {
        val row = it.first
        require(row.schemaVersion == 1 && row.binding == binding && row.bundleSha256 == bundleSha256 &&
            row.episode == episode && row.ownerPid > 1 && row.ownerStartTicks > 0 &&
            (row.predecessor == null || id.matches(row.predecessor) && row.predecessor != row.episode)) {
            "Foreign portable owner episode"
        }
    }
    private fun active(episode: String): Pair<PortableMailboxIntent,String> = intent(episode).also { (row,_) ->
        val path = dir(episode)
        require(listOf("result.json","failure.json","stop-intent.json").all { Files.notExists(path.resolve(it),NOFOLLOW_LINKS) }) {
            "Portable owner has completed, failed or begun stopping"
        }
        proof(row.ownerPid,row.ownerStartTicks)
    }
    private fun ready(episode: String, expected: String): Pair<PortableEpisodeReady,String> =
        read<PortableEpisodeReady>(dir(episode).resolve("ready.json")).also { (ready,_) ->
            require(ready.intentSha256 == expected && sha.matches(ready.proofSha256)) { "Foreign portable READY proof" }
        }
    fun terminal(episode: String): PortableEpisodeTerminal {
        val path = dir(episode)
        val (_, intentHash) = intent(episode)
        val (_, readyHash) = ready(episode,intentHash)
        val (stop, stopHash) = read<PortableEpisodeStopIntent>(path.resolve("stop-intent.json"))
        require(stop.intentSha256 == intentHash && stop.reason == "operator-controlled" &&
            stop.requestSha256 == readStopRequest(path,intentHash).second)
        val (result,_) = read<PortableEpisodeTerminal>(path.resolve("result.json"))
        require(result.intentSha256 == intentHash && result.stopIntentSha256 == stopHash && result.readySha256 == readyHash &&
            sha.matches(result.proofSha256) && Files.notExists(path.resolve("failure.json"),NOFOLLOW_LINKS)) {
            "Incomplete or changed original STOP receipt"
        }
        return result
    }

    /** Caller owns both native locks and RSS exclusion. Every existing episode must be
     * accounted along one completed chain; crash/unknown cannot advance it. */
    fun begin(episode: String, predecessor: String?, pid: Long, ticks: Long): Held {
        require(pid > 1 && ticks > 0)
        proof(pid,ticks)
        val path = dir(episode)
        ensure(episodes)
        val existing = Files.list(episodes).use { rows -> rows.limit(4097).map { it.fileName.toString() }.toList().toSet() }
        require(existing.size <= 4096 && episode !in existing && existing.all(id::matches)) { "Occupied or invalid owner episode registry" }
        val lineage = hashSetOf<String>()
        var prior = predecessor
        while (prior != null) {
            require(prior in existing && lineage.add(prior)) { "Broken or cyclic portable stop lineage" }
            terminal(prior)
            prior = intent(prior).first.predecessor
        }
        require(lineage == existing) { "Unaccounted prior portable owner; never start around uncertainty" }
        Files.createDirectory(path,mode)
        ReleasePrivateFiles.sync(episodes)
        ensure(path.resolve("health"))
        val request = PortableMailboxIntent(binding,bundleSha256,episode,predecessor,pid,ticks)
        return Held(path,request,save(path.resolve("intent.json"),request))
    }

    fun requestStop(episode: String): PortableEpisodeRequest {
        val (owner,intentHash) = active(episode)
        val request = PortableEpisodeRequest(intentHash,"stop",episode)
        proof(owner.ownerPid,owner.ownerStartTicks)
        save(dir(episode).resolve("stop-request.json"),request)
        return request
    }
    private fun readStopRequest(path: Path, intentHash: String): Pair<PortableEpisodeRequest,String> =
        read<PortableEpisodeRequest>(path.resolve("stop-request.json")).also { (request,_) ->
            require(request == PortableEpisodeRequest(intentHash,"stop",path.fileName.toString())) { "Foreign STOP request" }
        }

    /** Fresh status query (not an old active/ready record). Caller only gains a READY
     * response if the original foreground owner answers this exact nonce after recheck. */
    fun requestHealth(episode: String, nonce: String): PortableEpisodeRequest {
        require(healthId.matches(nonce))
        val (owner,intentHash) = active(episode)
        ready(episode,intentHash)
        val dir = dir(episode).resolve("health")
        ReleasePrivateFiles.directory(dir)
        require(Files.list(dir).use { it.limit(2049).count() } <= 2046L) { "Portable health receipt bound reached" }
        proof(owner.ownerPid,owner.ownerStartTicks)
        val request = PortableEpisodeRequest(intentHash,"health",nonce)
        save(dir.resolve("$nonce.request.json"),request)
        return request
    }

    fun health(episode: String, nonce: String, request: PortableEpisodeRequest): PortableEpisodeHealth? {
        require(healthId.matches(nonce))
        val (owner,intentHash) = active(episode)
        require(request == PortableEpisodeRequest(intentHash,"health",nonce))
        val (readiness,readyHash) = ready(episode,intentHash)
        val dir = dir(episode).resolve("health")
        val path = dir.resolve("$nonce.result.json")
        val failure = dir.resolve("$nonce.failure.json")
        if (Files.notExists(path,NOFOLLOW_LINKS) && Files.notExists(failure,NOFOLLOW_LINKS)) return null
        val (original, requestHash) = read<PortableEpisodeRequest>(dir.resolve("$nonce.request.json"))
        require(original == request)
        if (!Files.notExists(failure,NOFOLLOW_LINKS)) {
            val (refusal,_) = read<PortableEpisodeHealthFailure>(failure)
            require(Files.notExists(path,NOFOLLOW_LINKS) && refusal.requestSha256 == requestHash &&
                refusal.readySha256 == readyHash)
            proof(owner.ownerPid,owner.ownerStartTicks)
            error("Original portable owner could not verify current readiness (${refusal.type}); no READY inferred")
        }
        val (health,_) = read<PortableEpisodeHealth>(path)
        require(original == request && health.requestSha256 == requestHash && health.readySha256 == readyHash &&
            sha.matches(health.proofSha256) && health.scope == readiness.scope) { "Foreign portable health response" }
        proof(owner.ownerPid,owner.ownerStartTicks)
        return health
    }

    fun requestCase(episode: String, invocation: ActivationInput): PortableCaseRequest {
        val (owner,intentHash) = active(episode)
        require(ready(episode,intentHash).first.scope == PortableServingScope.PRIVATE_INSTALL)
        caseBytes(invocation)
        proof(owner.ownerPid,owner.ownerStartTicks)
        val request = PortableCaseRequest(intentHash,invocation)
        save(dir(episode).resolve("portable-case.request.json"),request)
        return request
    }
    private fun caseBytes(invocation: ActivationInput): ByteArray {
        val selected = generationRoot.resolve("qualification-evidence/portable-case-invocation.json")
        require(invocation.path == selected.toString() && sha.matches(invocation.sha256))
        return ReleasePrivateFiles.read(selected,65536).also { require(digest(it) == invocation.sha256) }
    }

    /** Drive the actual command mailbox on the retained owner thread. The supplied lifecycle
     * is the final native boundary; no installed caller can replace it with a fixture. */
    internal fun drive(episode: String,previous: String?,ownerPid: Long,ownerTicks: Long,scope: PortableServingScope,
        serve: (serving: () -> Unit, stopped: (PortableOwnerTerminal) -> Unit) -> Unit,
        verifyReady: () -> String,onReady: (PortableEpisodeReady) -> Unit,
        verifyTerminal: (PortableOwnerTerminal) -> Unit,
        runCase: ((ReleaseAcceptanceInvocation) -> RuntimeCommandResult)? = null,
        pause: () -> Unit = { Thread.sleep(300) }): PortableEpisodeTerminal {
        require(scope == PortableServingScope.PRIVATE_INSTALL || runCase == null)
        val held = begin(episode,previous,ownerPid,ownerTicks)
        var phase = "start"
        var stopHash: String? = null
        var terminal: PortableEpisodeTerminal? = null
        try {
            serve({
                phase = "ready"
                onReady(held.markReady(verifyReady(),scope))
                phase = "serving"
                while (!held.stopRequested()) {
                    held.answerHealth(verifyReady)
                    if (held.stopRequested()) break
                    if (runCase != null) held.answerCase(runCase)
                    pause()
                }
                stopHash = held.beginStop()
                phase = "stop"
            },{ stopped ->
                require(stopped.episode.episodeId == episode && stopped.episode.binding == binding &&
                    stopped.episode.bundleSha256 == bundleSha256 && stopped.episode.ownerPid == ownerPid &&
                    stopped.episode.ownerStartTicks == ownerTicks &&
                    stopped.episode.recovered == (scope == PortableServingScope.ISOLATED_RESTORE_CI_NONPOLLING))
                verifyTerminal(stopped)
                terminal = held.completeStop(requireNotNull(stopHash),ReleaseLocks.sha256(
                    PortableOwnerEpisodes.json.encodeToString(stopped).encodeToByteArray()))
            })
            return requireNotNull(terminal)
        } catch (failure: Exception) {
            val interrupted = Thread.interrupted() || failure is InterruptedException
            try { held.failure(phase,failure) } catch (record: Exception) { failure.addSuppressed(record) }
            finally { if (interrupted) Thread.currentThread().interrupt() }
            throw failure
        }
    }

    internal inner class Held internal constructor(private val path: Path, val episode: PortableMailboxIntent, val intentSha256: String) {
        private val thread = Thread.currentThread()
        private fun held() {
            check(Thread.currentThread() === thread)
            proof(episode.ownerPid,episode.ownerStartTicks)
            require(intent(episode.episode) == (episode to intentSha256))
        }
        fun markReady(proofSha256: String,scope: PortableServingScope = PortableServingScope.PRIVATE_INSTALL): PortableEpisodeReady {
            held()
            require(sha.matches(proofSha256))
            val ready = PortableEpisodeReady(intentSha256,proofSha256,scope)
            save(path.resolve("ready.json"),ready)
            return ready
        }
        fun stopRequested(): Boolean {
            held()
            return !Files.notExists(path.resolve("stop-request.json"),NOFOLLOW_LINKS)
        }
        fun beginStop(): String {
            held()
            ready(episode.episode,intentSha256)
            val (_, requestHash) = readStopRequest(path,intentSha256)
            return save(path.resolve("stop-intent.json"),PortableEpisodeStopIntent(intentSha256,requestHash,"operator-controlled"))
        }
        fun completeStop(stopHash: String, proofSha256: String): PortableEpisodeTerminal {
            held()
            val (_, readyHash) = ready(episode.episode,intentSha256)
            val (record, observedStopHash) = read<PortableEpisodeStopIntent>(path.resolve("stop-intent.json"))
            require(sha.matches(proofSha256) && stopHash == observedStopHash && record.intentSha256 == intentSha256 &&
                record.requestSha256 == readStopRequest(path,intentSha256).second && record.reason == "operator-controlled")
            val result = PortableEpisodeTerminal(intentSha256,readyHash,stopHash,proofSha256)
            save(path.resolve("result.json"),result)
            return result
        }
        fun stop(stopAndProve: () -> String): PortableEpisodeTerminal {
            val stopHash = beginStop()
            held()
            return completeStop(stopHash,stopAndProve())
        }
        fun answerCase(run: (ReleaseAcceptanceInvocation) -> RuntimeCommandResult) {
            held()
            val request = path.resolve("portable-case.request.json")
            val attempted = path.resolve("portable-case.intent.json")
            if (Files.notExists(request,NOFOLLOW_LINKS) || !Files.notExists(attempted,NOFOLLOW_LINKS)) return
            ready(episode.episode,intentSha256)
            val (selected,requestHash) = read<PortableCaseRequest>(request)
            require(selected.ownerIntentSha256 == intentSha256)
            save(attempted,selected)
            val result = try {
                val invocation = wire.decodeFromString<ReleaseAcceptanceInvocation>(caseBytes(selected.invocation)
                    .decodeToString(throwOnInvalidSequence = true))
                PortableCaseResult(requestHash,run(invocation).exitCode)
            }
            catch (interrupted: InterruptedException) { Thread.currentThread().interrupt(); throw interrupted }
            catch (error: Exception) { PortableCaseResult(requestHash,null,error.javaClass.simpleName) }
            held()
            save(path.resolve("portable-case.result.json"),result)
        }
        fun answerHealth(verifyReady: () -> String) {
            held()
            val (readiness,readyHash) = ready(episode.episode,intentSha256)
            val root = path.resolve("health")
            val requests = Files.list(root).use { rows -> rows.limit(2049).map { it.fileName.toString() }.toList() }
            require(requests.size <= 2048 && requests.all { name ->
                listOf(".request.json", ".result.json", ".failure.json").any { suffix ->
                    name.endsWith(suffix) && healthId.matches(name.removeSuffix(suffix))
                }
            })
            for (name in requests.filter { it.endsWith(".request.json") }.sorted()) {
                val nonce = name.removeSuffix(".request.json")
                val answer = root.resolve("$nonce.result.json")
                val failure = root.resolve("$nonce.failure.json")
                if (!Files.notExists(answer,NOFOLLOW_LINKS) || !Files.notExists(failure,NOFOLLOW_LINKS)) continue
                val (request,requestHash) = read<PortableEpisodeRequest>(root.resolve(name))
                require(request == PortableEpisodeRequest(intentSha256,"health",nonce))
                val observed = try { verifyReady().also { require(sha.matches(it)) } }
                catch (interrupted: InterruptedException) { Thread.currentThread().interrupt(); throw interrupted }
                catch (error: Exception) {
                    held()
                    save(failure,PortableEpisodeHealthFailure(requestHash,readyHash,error.javaClass.simpleName))
                    break // A failed readback is not a STOP or loss of the original owner.
                }
                held()
                save(answer,PortableEpisodeHealth(requestHash,readyHash,observed,readiness.scope))
                break // STOP has priority before the next health check.
            }
        }
        fun failure(phase: String, error: Exception) {
            held()
            require(phase in setOf("start", "ready", "serving", "stop"))
            save(path.resolve("failure.json"),PortableEpisodeFailure(intentSha256,phase,error.javaClass.simpleName))
        }
    }
}

package net.datamancy.platform

import java.net.InetAddress
import java.net.URI
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.cert.CertificateFactory
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*

/** Retained owner's actual managed lane lifecycle. The selected Worklane/native
 * receipts are reused; an episode wrapper never reinterprets an unknown effect. */
internal class PortableManagedRuntime private constructor(private val host: PortableHostRuntime,
    private val bundle: GenerationBundle, private val bundleSha: String) {
    private val context = host.context
    private val root = context.generationRoot
    private val plan = requireNotNull(bundle.request.managedLanes)
    private val runtimeFactory: (Path, ManagedLanePlan) -> ManagedLaneRuntime = { path, selected ->
        require(path == root && selected == plan)
        ManagedLaneRuntime.portable(host, selected)
    }

    @Serializable private data class Episode(val binding: PortableRunBinding, val bundleSha256: String,
        val episodeId: String, val ordinal: Int, val operation: String)
    @Serializable private data class Mark(val intentSha256: String, val nativeResultSha256: String,
        val brokerUnitSha256: String, val starts: Map<String, String>, val brokerMainPid: Long,
        val brokerSocketInode: String)

    private fun entry(episodeId: String): PortableOwnerEpisodes.Entry = PortableOwnerEpisodes.current(root).also {
        require(it.episode.episodeId == episodeId && it.episode.binding == context.binding &&
            it.episode.bundleSha256 == bundleSha && it.episode.ordinal in 1..1000000 && !it.episode.recovered)
        require(it.episode.ownerPid == ProcessHandle.current().pid()) { "Original retained managed owner required" }
        host.requireOwnerLocks(it.episode.ownerPid, it.episode.ownerStartTicks)
    }
    private fun id(ordinal: Int) = "portable-$ordinal"
    private fun operation(ordinal: Int) = if (ordinal == 1) "managed-start" else "resume-${id(ordinal)}"
    private fun startNative(ordinal: Int) = root.resolve(if (ordinal == 1) "managed-start.result.json"
        else "managed-resume-${id(ordinal)}.result.json")
    private fun stopNative(ordinal: Int) = root.resolve("managed-isolate-${id(ordinal)}.result.json")
    private fun slot(ordinal: Int) = root.resolve("managed/episode-${id(ordinal)}")

    private fun record(leaf: Path) = ReleasePrivateFiles.read(leaf,1048576)
    private fun toBytes(value: Episode) = PortableInstallContract.canonical(json.encodeToJsonElement(Episode.serializer(),value))
    private fun toBytes(value: Mark) = PortableInstallContract.canonical(json.encodeToJsonElement(Mark.serializer(),value))
    private fun mark(dir: Path, kind: String): Mark {
        val i = record(dir.resolve("$kind.intent.json"))
        return PortableInstallContract.decodeCanonical<Mark>(record(dir.resolve("$kind.result.json"))).also {
            require(it.intentSha256 == ReleaseLocks.sha256(i)) { "Missing exact managed $kind episode receipt" }
        }
    }

    fun start(episode: String, serving: (String,String,RuntimeStore) -> Unit) {
        val owner = entry(episode)
        val ordinal = owner.episode.ordinal
        val dir = slot(ordinal)
        val previous = if (ordinal > 1) mark(slot(ordinal - 1),"stop") else null
        if (previous != null) require(previous.nativeResultSha256 == ReleaseLocks.sha256(record(stopNative(ordinal-1))))
        val identity = identity(host,bundle,bundleSha,serving)
        require(Files.notExists(dir,NOFOLLOW_LINKS)) { "Managed episode already attempted; never replay" }
        Files.createDirectory(dir,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        ReleasePrivateFiles.sync(dir.parent)
        val intent = toBytes(Episode(context.binding,bundleSha,episode,ordinal,"start"))
        ReleasePrivateFiles.save(dir.resolve("start.intent.json"),intent)
        val unit = if (ordinal == 1) {
            requireNotNull(ManagedGenerationLifecycle.prepareInitial(bundle,root,host,runtimeFactory))
            val reader = requireNotNull(plan.readerSubject)
            ManagedIdentityProvision.initial(bundle,root.resolve("managed/identity"),reader,identity.issuer,identity.transport,
                identity.reader::bearer, identity.routes)
            requireNotNull(ManagedGenerationLifecycle.start(bundle,root,recovered = false,initial = true,
                host = host,runtimeFactory = runtimeFactory)).brokerUnitSha256
        } else {
            requireNotNull(previous)
            requireBoundIdentity(host,bundle)
            requireNotNull(ManagedGenerationLifecycle.resumeOriginal(bundle,root,id(ordinal-1),id(ordinal),host,runtimeFactory))
            previous.brokerUnitSha256
        }
        val action = operation(ordinal)
        val observations = plan.lanes.associate { lane -> lane.kind.name to
            runtimeFactory(root,plan).recorded(lane,ManagedLaneOperation.START,action).resultSha256 }
        val active = NativeManagedBrokerSupervisor(plan,root,host = host).inspect()
        require(active.active && active.unitSha256 == unit && active.mainPid > 1 && active.socketInode != null)
        ReleasePrivateFiles.save(dir.resolve("start.result.json"),toBytes(Mark(ReleaseLocks.sha256(intent),
            ReleaseLocks.sha256(record(startNative(ordinal))),unit,observations,active.mainPid,active.socketInode.toString())))
    }

    fun requireReady(episode: String) {
        val owner = entry(episode)
        val ordinal = owner.episode.ordinal
        val start = mark(slot(ordinal),"start")
        require(start.nativeResultSha256 == ReleaseLocks.sha256(record(startNative(ordinal))) &&
            Files.notExists(slot(ordinal).resolve("stop.intent.json"),NOFOLLOW_LINKS))
        requireBoundIdentity(host,bundle)
        val active = NativeManagedBrokerSupervisor(plan,root,host = host).inspect()
        require(active.active && active.unitSha256 == start.brokerUnitSha256 && active.mainPid == start.brokerMainPid &&
            active.socketInode?.toString() == start.brokerSocketInode)
        val runtime = runtimeFactory(root,plan)
        for (lane in plan.lanes) require(runtime.recorded(lane,ManagedLaneOperation.START,operation(ordinal)).resultSha256 ==
            start.starts.getValue(lane.kind.name)) { "Current managed lane does not match original episode readback" }
    }

    fun requireInitialAdmission() {
        require(Files.notExists(slot(1),NOFOLLOW_LINKS) &&
            Files.notExists(root.resolve("managed-initial.intent.json"),NOFOLLOW_LINKS)) { "Managed preparation already attempted" }
        val selected = plan.native
        val broker = ManagedLaneBrokerService.unit(plan,root,host.ownerUid.toInt(),host)
        require(Files.notExists(host.userUnits.resolve(broker.name),NOFOLLOW_LINKS) &&
            ReleaseLocks.sha256(ReleasePrivateFiles.read(Path.of(selected.storageConfig.path),1048576)) == selected.storageConfig.sha256) {
            "Managed unit/Worklane source does not select a fresh owner slot"
        }
    }
    fun requireRestartAdmission(previousEpisode: String) {
        requireBoundIdentity(host,bundle)
        requireQuiescent(previousEpisode)
    }

    fun stop(episode: String) {
        val ordinal = entry(episode).episode.ordinal
        val dir = slot(ordinal)
        val start = mark(dir,"start")
        require(start.nativeResultSha256 == ReleaseLocks.sha256(record(startNative(ordinal))))
        requireStoppable(start)
        val intent = toBytes(Episode(context.binding,bundleSha,episode,ordinal,"stop"))
        ReleasePrivateFiles.save(dir.resolve("stop.intent.json"),intent)
        val result = requireNotNull(ManagedGenerationLifecycle.isolate(bundle,root,id(ordinal),host,runtimeFactory,
            startOperationId = operation(ordinal), selectedPortableFence = true))
        require(result.brokerSocketAbsent && result.brokerUnitSha256 == start.brokerUnitSha256)
        ReleasePrivateFiles.save(dir.resolve("stop.result.json"),toBytes(Mark(ReleaseLocks.sha256(intent),
            ReleaseLocks.sha256(record(stopNative(ordinal))),start.brokerUnitSha256,result.lanes.mapKeys { it.key.name }
                .mapValues { it.value.resultSha256 },0L,"absent")))
    }

    private fun requireStoppable(start: Mark) {
        val unit = ManagedLaneBrokerService.unit(plan,root,host.ownerUid.toInt(),host)
        require(unit.sha256 == start.brokerUnitSha256 && ReleaseLocks.sha256(ReleasePrivateFiles.read(host.userUnits.resolve(unit.name),65536)) == unit.sha256)
        val manager = PortableOwnerCommands(host).userSystemctl(context.generation,listOf("show",unit.name,
            "--property=Id,ActiveState,MainPID,FragmentPath,NeedDaemonReload","--no-pager")).run(20,8192)
        val fields = manager.output.trimEnd().lines().associate { line -> line.split('=',limit=2).let { require(it.size == 2); it[0] to it[1] } }
        require(manager.exitCode == 0 && fields["Id"] == unit.name && fields["FragmentPath"] == host.userUnits.resolve(unit.name).toString() &&
            fields["NeedDaemonReload"] == "no" && fields["MainPID"]?.toLongOrNull() in setOf(0L,start.brokerMainPid)) {
            "Unknown or foreign managed service; refuse STOP"
        }
        if (Files.exists(unit.socket,NOFOLLOW_LINKS)) require(Files.readAttributes(unit.socket,
            java.nio.file.attribute.BasicFileAttributes::class.java,NOFOLLOW_LINKS).fileKey().toString() == start.brokerSocketInode)
    }

    fun requireQuiescent(episode: String) {
        val terminal = PortableOwnerEpisodes.list(root).single { it.episode.episodeId == episode }
        require(terminal.episode.binding == context.binding && terminal.episode.bundleSha256 == bundleSha)
        val ordinal = terminal.episode.ordinal
        val stopped = mark(slot(ordinal),"stop")
        require(stopped.nativeResultSha256 == ReleaseLocks.sha256(record(stopNative(ordinal))))
        val inactive = NativeManagedBrokerSupervisor(plan,root,host = host).inspect()
        require(!inactive.active && inactive.mainPid == 0L && inactive.socketInode == null && inactive.unitSha256 == stopped.brokerUnitSha256)
        val runtime = runtimeFactory(root,plan)
        for (lane in plan.lanes) require(runtime.recorded(lane,ManagedLaneOperation.ISOLATE,id(ordinal)).let {
            it.isolated && it.resultSha256 == stopped.starts.getValue(lane.kind.name) })
    }

    @Serializable internal data class SavedOriginal(val source: PortableRunBinding, val sourceBundleSha256: String,
        val episodeId: String, val sourceTerminalSha256: String, val sourceLaneId: String, val sourceSession: String,
        val sourceCid: String, val sourceStateSha256: String, val sourceConfigSha256: String?, val windowIds: List<String>,
        val windowId: String, val conversationId: String)

    /** Non-qualification original saved pane proof; typed observations come from the
     * stopped physical lane and exact original session file, not from a UI receipt. */
    fun captureSavedPane(episode: String, output: Path): Path {
        requireQuiescent(episode)
        val owner = PortableOwnerEpisodes.list(root).single { it.episode.episodeId == episode }
        val stopped = ReleaseLocks.sha256(record(stopNative(owner.episode.ordinal)))
        val (readback,cid) = runtimeFactory(root,plan).stoppedSavedRestoreSource()
        val lane = plan.lanes.first()
        val home = root.resolve("managed/home")
        require(readback == ManagedSourceLaneReadback(plan.generation,lane.laneId,
            "worklane-${lane.session}-${lane.laneId}",home.toString(),plan.native.manifest.sha256) && savedHex(cid))
        val state = ManagedSavedState.read(ManagedSavedState.path(home,lane.session))
        val document = Json.parseToJsonElement(state.decodeToString(throwOnInvalidSequence=true)).jsonObject
        val windows = document.getValue("windows").jsonArray.map { it.jsonObject }
        val selected = windows.single { it["custom_name"] == JsonPrimitive("worklane-pi") && it["agent_session_harness"] == JsonPrimitive("pi") }
        val ids = windows.map { it.getValue("id").jsonPrimitive.content }.sorted()
        val window = selected.getValue("id").jsonPrimitive.content
        val conversation = selected.getValue("agent_session_id").jsonPrimitive.content
        ManagedSavedState.project(state,lane.session,"portable-pane-check",ids,window,conversation) // validates accepted format only
        val configuration = home.resolve(".config/tuios/config.toml")
        val config = if (Files.notExists(configuration,NOFOLLOW_LINKS)) null else ReleaseLocks.sha256(ManagedSavedState.read(configuration))
        require(output.parent.parent == root.resolve("kopia-captures") &&
            output.parent.fileName.toString().matches(Regex("cap-[a-f0-9]{12}")) && output.fileName.toString() == "portable-saved-pane.json")
        ReleasePrivateFiles.directory(output.parent)
        val original = SavedOriginal(context.binding,bundleSha,episode,stopped,lane.laneId,lane.session,cid,
            ReleaseLocks.sha256(state),config,ids,window,conversation)
        requireQuiescent(episode)
        require(runtimeFactory(root,plan).stoppedSavedRestoreSource() == (readback to cid))
        ReleasePrivateFiles.save(output,PortableInstallContract.canonical(json.encodeToJsonElement(SavedOriginal.serializer(),original)))
        return output
    }

    internal class Saved(private val host: PortableHostRuntime, private val bundle: GenerationBundle,
        private val expected: String, private val original: SavedOriginal, private val originalPin: String,
        private val sourceOwner: PortableManagedRuntime) {
        private val root = host.generationRoot
        private val plan = requireNotNull(bundle.request.managedLanes)
        private val lane = plan.lanes.single { it.kind == ManagedLaneKind.WORKLANE }
        private val path = root.resolve("managed/portable-saved")
        private val physical = root.resolve("managed/worklane")
        private fun backend() = ManagedLaneRuntime.portable(host,plan,cold=true).savedRestoreBackend()
        private fun current(episode: String) = PortableOwnerEpisodes.current(root).also {
            require(it.episode.episodeId == episode && it.episode.recovered && it.episode.ordinal == 1 &&
                it.episode.binding == host.context.binding && it.episode.bundleSha256 == expected &&
                it.episode.ownerPid == ProcessHandle.current().pid())
            host.requireOwnerLocks(it.episode.ownerPid,it.episode.ownerStartTicks)
        }
        private fun sourceFence() {
            sourceOwner.requireQuiescent(original.episodeId)
            val observed = sourceOwner.runtimeFactory(sourceOwner.root,sourceOwner.plan).stoppedSavedRestoreSource()
            val home = sourceOwner.root.resolve("managed/home")
            require(observed.second == original.sourceCid && observed.first.sourceLaneId == original.sourceLaneId &&
                observed.first.sourceManagedHome == home.toString() && ReleaseLocks.sha256(ManagedSavedState.read(
                    ManagedSavedState.path(home,original.sourceSession))) == original.sourceStateSha256)
            val sourceEntry = PortableOwnerEpisodes.list(sourceOwner.root).single { it.episode.episodeId == original.episodeId }
            require(ReleaseLocks.sha256(sourceOwner.record(sourceOwner.stopNative(sourceEntry.episode.ordinal))) == original.sourceTerminalSha256)
        }
        private fun <T> put(name: String, serializer: kotlinx.serialization.KSerializer<T>, value: T): String {
            val raw = PortableInstallContract.canonical(json.encodeToJsonElement(serializer,value))
            ReleasePrivateFiles.save(path.resolve(name),raw)
            return ReleaseLocks.sha256(raw)
        }
        private inline fun <reified T> read(name: String): Pair<T,String> {
            val raw = ReleasePrivateFiles.read(path.resolve(name),4194304)
            return PortableInstallContract.decodeCanonical<T>(raw) to ReleaseLocks.sha256(raw)
        }
        @Serializable private data class Intent(val target: PortableRunBinding, val targetBundleSha256: String, val episode: String,
            val capturedSha256: String, val importSha256: String, val stateSha256: String)
        @Serializable private data class Finish(val intentSha256: String, val coldSha256: String, val targetCid: String, val pane: JsonObject)
        @Serializable private data class Stop(val startSha256: String, val cid: String)
        private fun requireSafeHome(home: Path) {
            require(listOf(".config/systemd", ".local/share/systemd", ".config/environment.d", ".config/autostart",
                ".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshenv", ".zprofile",
                ".zlogin", ".pam_environment").all { Files.notExists(home.resolve(it), NOFOLLOW_LINKS) }) {
                "Saved Worklane home contains unreviewed startup configuration"
            }
            val zsh = home.resolve(".zshrc")
            if (!Files.notExists(zsh,NOFOLLOW_LINKS)) require(ManagedSavedState.read(zsh).contentEquals(
                "cd \"\${WORKLANE_WORKSPACE:-\$HOME}\" 2>/dev/null || true\n".encodeToByteArray()))
            listOf(".tmp", ".config", ".config/tuios").map(home::resolve).forEach {
                if (!Files.notExists(it,NOFOLLOW_LINKS)) require(Files.isDirectory(it,NOFOLLOW_LINKS) && it.toRealPath() == it)
            }
        }
        fun start(episode: String) {
            current(episode); sourceFence()
            require(Files.notExists(path,NOFOLLOW_LINKS)) { "Original saved pane attempt already exists" }
            val import = ReleasePrivateFiles.read(root.resolve("managed-import.result.json"),1048576)
            val imported = json.decodeFromString<ManagedImportResult>(import.decodeToString(throwOnInvalidSequence=true))
            val importedIntent = ReleasePrivateFiles.read(root.resolve("managed-import.intent.json"),1048576)
            val claim = json.decodeFromString<ManagedImportIntent>(importedIntent.decodeToString(throwOnInvalidSequence=true))
            require(imported.intentSha256 == ReleaseLocks.sha256(importedIntent) && claim.sourceGeneration == original.source.generation &&
                claim.targetGeneration == plan.generation && claim.targetBundleSha256 == expected &&
                claim.sourceBundleSha256 == original.sourceBundleSha256 && claim.captureId == bundle.recoverySourceKopia?.id &&
                imported.imports.keys == ManagedLaneKind.entries.toSet() && imported.imports.values.all { it.isolated })
            val home = root.resolve("managed/home")
            require(home.toRealPath() == home && lane.laneId != original.sourceLaneId && lane.session != original.sourceSession)
            requireSafeHome(home)
            val source = ManagedSavedState.path(home,original.sourceSession)
            val target = ManagedSavedState.path(home,lane.session)
            val state = ManagedSavedState.read(source)
            require(Files.notExists(target,NOFOLLOW_LINKS) && ReleaseLocks.sha256(state) == original.sourceStateSha256 &&
                Files.list(source.parent).use { it.filter { p -> p.fileName.toString().endsWith(".json") }.toList() } == listOf(source))
            val config = home.resolve(".config/tuios/config.toml")
            val savedConfig = if (Files.notExists(config,NOFOLLOW_LINKS)) null else ManagedSavedState.read(config)
            require(savedConfig?.let(ReleaseLocks::sha256) == original.sourceConfigSha256)
            val projected = ManagedSavedState.project(state,original.sourceSession,lane.session,original.windowIds,original.windowId,original.conversationId)
            val backend = backend()
            val native = backend.savedRestoreDispatch()
            native.requireSupported(); backend.requireSavedRestoreVacant(lane,physical)
            Files.createDirectory(path,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))); ReleasePrivateFiles.sync(path.parent)
            val intent = Intent(host.context.binding,expected,episode,originalPin,ReleaseLocks.sha256(import),ReleaseLocks.sha256(projected))
            val intentSha = put("start.intent.json",Intent.serializer(),intent)
            ReleasePrivateFiles.save(path.resolve("original-state.json"),state)
            Files.delete(source); ReleasePrivateFiles.sync(source.parent)
            if (savedConfig != null) {
                ReleasePrivateFiles.save(path.resolve("suppressed-config.toml"),savedConfig)
                Files.delete(config); ReleasePrivateFiles.sync(config.parent)
            }
            java.nio.channels.FileChannel.open(target,setOf(java.nio.file.StandardOpenOption.CREATE_NEW,
                java.nio.file.StandardOpenOption.WRITE,NOFOLLOW_LINKS),PosixFilePermissions.asFileAttribute(
                PosixFilePermissions.fromString("rw-------"))).use { out ->
                val buffer = java.nio.ByteBuffer.wrap(projected)
                while (buffer.hasRemaining()) out.write(buffer)
                out.force(true)
            }
            ReleasePrivateFiles.sync(target.parent)
            native.prepare(lane,intent.stateSha256)
            val cold = backend.savedRestoreContainer(lane,physical,false,original.sourceCid)
            val coldSha = put("cold.result.json",ManagedSavedRestoreCold.serializer(),ManagedSavedRestoreCold(intentSha,cold.first,cold.second))
            sourceFence(); backend.requireSavedRestoreNeverStarted(cold.first)
            val pane = backend.startPortableSavedPane(lane,cold.first,original.sourceCid,intent.stateSha256,original.windowId,original.conversationId)
            require(backend.savedRestoreContainer(lane,physical,true,original.sourceCid) == cold)
            put("start.result.json",Finish.serializer(),Finish(intentSha,coldSha,cold.first,pane))
        }
        private fun finished(episode: String): Triple<Finish,String,ManagedSavedRestoreCold> {
            val (intent,isum) = read<Intent>("start.intent.json")
            val (cold,csum) = read<ManagedSavedRestoreCold>("cold.result.json")
            val result = read<Finish>("start.result.json")
            require(intent.target == host.context.binding && intent.targetBundleSha256 == expected && intent.episode == episode &&
                intent.capturedSha256 == originalPin && cold.intentSha256 == isum && result.first.intentSha256 == isum &&
                result.first.coldSha256 == csum && result.first.targetCid == cold.targetContainerId && cold.targetContainerId != original.sourceCid)
            return Triple(result.first,result.second,cold)
        }
        fun requireReady(episode: String) {
            current(episode)
            val (start,_,cold) = finished(episode)
            require(Files.notExists(path.resolve("stop.intent.json"),NOFOLLOW_LINKS))
            val backend = backend()
            require(backend.savedRestoreContainer(lane,physical,true,original.sourceCid) == (start.targetCid to cold.targetConfigSha256) &&
                backend.requirePortableSavedPane(lane,original.windowId,original.conversationId) == start.pane)
        }
        fun stop(episode: String) {
            current(episode)
            val (start,sha,cold) = finished(episode)
            val backend = backend()
            val exact = backend.savedRestoreContainer(lane,physical,null,original.sourceCid)
            require(exact == (start.targetCid to cold.targetConfigSha256))
            val record = Stop(sha,exact.first)
            put("stop.intent.json",Stop.serializer(),record)
            if (backend.savedRestoreContainerRunning(exact.first)) backend.stopSavedRestoreContainer(exact.first)
            require(backend.savedRestoreContainer(lane,physical,false,original.sourceCid) == exact)
            put("stop.result.json",Stop.serializer(),record)
        }
        fun requireQuiescent(episode: String) {
            val (start,sha,cold) = finished(episode)
            val original = read<Stop>("stop.intent.json").first
            require(original == Stop(sha,start.targetCid) && read<Stop>("stop.result.json").first == original &&
                backend().savedRestoreContainer(lane,physical,false,this.original.sourceCid) == (start.targetCid to cold.targetConfigSha256))
        }
    }

    companion object {
        const val SAVED_RECOVERY_FILE = "controller/managed-portable/saved-pane.json"
        private val json = PortableInstallContract.json
        private fun bundleSha(host: PortableHostRuntime, bundle: GenerationBundle): String {
            val raw = ReleasePrivateFiles.read(host.generationRoot.resolve("bundle.json"),4194304)
            require(json.decodeFromString<GenerationBundle>(raw.decodeToString(throwOnInvalidSequence=true)) == bundle)
            PortablePrivateRoutes.requireContext(bundle,host.context)
            return ReleaseLocks.sha256(raw)
        }
        fun open(host: PortableHostRuntime, release: PortableReleaseInputs, bundle: GenerationBundle): PortableManagedRuntime {
            host.requireOwner()
            require(!host.context.detachedFixture && bundle.recoverySourceKopia == null)
            val hash = bundleSha(host,bundle)
            SiteOwnerships.checkSealed(bundle)
            val plan = requireNotNull(bundle.request.managedLanes)
            PortableManagedSource.requireMaterialized(host.context,release,plan)
            ManagedBrokerHostSource.requireSelectedOAuthAuthority(host.context.generation,requireNotNull(plan.native.brokerHost),host.context)
            release.piRuntime()
            PortableReleaseInputProducer.hostArtifact(host.context,"node")
            PortableReleaseInputProducer.hostArtifact(host.context,"python3")
            host.requireUserUnits()
            return PortableManagedRuntime(host,bundle,hash)
        }
        fun openSaved(host: PortableHostRuntime, inputs: PortableReleaseInputs, source: GenerationBundle,
            target: GenerationBundle, manifest: CapsuleManifest, payloadRoot: Path): Saved {
            val context = host.context
            host.requireOwner(); inputs.requireContext(context)
            val sourceContext = context.copy(generation=source.request.id)
            require(!context.detachedFixture && sourceContext.generation != context.generation &&
                source.request.portable == sourceContext.binding && target.request.portable == context.binding &&
                target.request.managedLanes?.native?.brokerHost == null &&
                target.recoverySourceKopia?.let { it.id == manifest.id && it.generation == source.request.id && it.bundleSha256 == manifest.bundleSha256 } == true &&
                manifest.generation == source.request.id && SAVED_RECOVERY_FILE in manifest.controllerFiles)
            val file = manifest.files.single { it.name == SAVED_RECOVERY_FILE }
            val bytes = ReleasePrivateFiles.read(payloadRoot.resolve(file.name),65536)
            require(bytes.size.toLong() == file.bytes && ReleaseLocks.sha256(bytes) == file.sha256)
            val pane = PortableInstallContract.decodeCanonical<SavedOriginal>(bytes)
            val old = open(PortableHostRuntime.from(sourceContext),PortableReleaseInputs.open(sourceContext),source)
            require(pane.source == sourceContext.binding && pane.sourceBundleSha256 == manifest.bundleSha256 && old.bundleSha == manifest.bundleSha256)
            return Saved(host,target,bundleSha(host,target),pane,file.sha256,old)
        }
        private data class Identity(val routes: PortablePrivateRoutes, val transport: PinnedLaneIdentityTransport,
            val reader: ManagedLaneNativeReader, val issuer: NativeManagedAgentTokenIssuer)
        private fun identity(host: PortableHostRuntime, bundle: GenerationBundle, expected: String,
            serving: ((String,String,RuntimeStore) -> Unit)? = null): Identity {
            val context = host.context
            val root = context.generationRoot
            val routes = PortablePrivateRoutes.from(context)
            val member = bundle.members.single()
            val spec = member.spec
            val manifest = CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(spec.fragmentBinding))
            val owner = PortableRouteOwnerProof(host,bundle,expected)
            val reported = owner.requireServing("keycloak",requireOriginalOwner = serving != null)
            serving?.invoke("keycloak",reported.start.containerId,spec.store)
            val inspect = spec.store.readbackCommands(host).run(listOf("container","inspect",reported.start.containerId))
            require(inspect.exitCode == 0 && inspect.output.length in 1..131072)
            val native = Json.parseToJsonElement(inspect.output).jsonArray.single().jsonObject
            require(native.getValue("Id").jsonPrimitive.content == reported.start.containerId &&
                native.getValue("State").jsonObject.getValue("Running").jsonPrimitive.boolean)
            val network = native.getValue("NetworkSettings").jsonObject.getValue("Networks").jsonObject
            val keycloak = network.getValue("p0v3-live-${spec.name}-identity-web").jsonObject.getValue("IPAddress").jsonPrimitive.content
            require(keycloak.matches(Regex("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")) && InetAddress.getByName(keycloak).isSiteLocalAddress)
            val auth = routes.host("auth")
            val leafSource = CanonicalCaddyServedLeafReadback.portable(context,bundle,expected,manifest)
            val leaf = leafSource.verify(auth)
            val observed = json.decodeFromString<CaddyServedLeafReadback>(ReleasePrivateFiles.read(Path.of(leaf.path),8192)
                .also { require(ReleaseLocks.sha256(it) == leaf.sha256) }.decodeToString(throwOnInvalidSequence=true))
            val address = URI(leafSource.verifiedPrivateEndpoint(auth)).host
            require(address != keycloak)
            val inputs = context.memberRoot.resolve("inputs")
            fun checked(name: String, max: Int = 65536): ByteArray = ReleasePrivateFiles.read(inputs.resolve(name),max).also {
                require(ReleaseLocks.sha256(it) == member.inputHashes.getValue(name))
            }
            val route = CanonicalPrivateIngressTrust.project(manifest,spec,routes).getValue(auth)
            val ca = if (route.mode == PrivateIngressTrustMode.POST_START_CADDY_CA) {
                Path.of(CanonicalCaddyInternalCaCustody.portable(context,bundle,expected,manifest).activationInput().path)
            } else inputs.resolve(requireNotNull(route.caInput))
            require(ReleaseLocks.sha256(ReleasePrivateFiles.read(ca,65536)) == observed.caSha256)
            checked("identity-ca.pem")
            val privateLeaf = CertificateFactory.getInstance("X.509").generateCertificate(checked("identity-web.pem").inputStream())
            val plan = requireNotNull(bundle.request.managedLanes)
            val source = requireNotNull(plan.native.brokerHost)
            val clients = Json.parseToJsonElement(checked("identity-realm.json",4194304).decodeToString(throwOnInvalidSequence=true))
                .jsonObject.getValue("clients").jsonArray.map { it.jsonObject }
            for ((name,pin) in mapOf("managed-lane-agent" to source.agentSecret,"managed-lane-reader" to source.readerSecret)) require(
                clients.single { it.getValue("clientId").jsonPrimitive.content == name }.getValue("secret").jsonPrimitive.content ==
                    source.secret(pin,context.generation,context)) { "Sealed Keycloak service-account source differs" }
            val transport = PinnedLaneIdentityTransport(ca,observed.servedLeafDerSha256,inputs.resolve("identity-ca.pem"),
                ReleaseLocks.sha256(privateLeaf.encoded),"managed-lane-agent", { source.secret(source.agentSecret,context.generation,context) },
                mapOf(auth to address,"keycloak" to keycloak),routes)
            val reader = ManagedLaneNativeReader(transport,plan.generation,requireNotNull(plan.readerSubject),
                { source.secret(source.readerSecret,context.generation,context) })
            val issuer = NativeManagedAgentTokenIssuer { generation, subject ->
                require(generation == context.generation && subject == plan.lanes.first().subject)
                transport.agentBearer(generation,subject,source.secret(source.agentSecret,generation,context))
            }
            return Identity(routes,transport,reader,issuer)
        }
        fun requireBoundIdentity(host: PortableHostRuntime, bundle: GenerationBundle) {
            val expected = bundleSha(host,bundle)
            val routes = PortablePrivateRoutes.from(host.context)
            NativeManagedIdentityLedger(host.generationRoot.resolve("managed/identity"),routes)
                .requireBound(requireNotNull(bundle.request.managedLanes),expected)
        }
        fun serveBroker(host: PortableHostRuntime, inputs: PortableReleaseInputs, configurationSha256: String) {
            val root = host.generationRoot
            val bundle = json.decodeFromString<GenerationBundle>(ReleasePrivateFiles.read(root.resolve("bundle.json"),4194304)
                .decodeToString(throwOnInvalidSequence=true))
            val admitted = open(host,inputs,bundle)
            val plan = admitted.plan
            require(plan.native.broker?.configuration?.sha256 == configurationSha256)
            val episode = PortableOwnerEpisodes.current(root).episode
            host.requireOwnerLocks(episode.ownerPid,episode.ownerStartTicks)
            require(episode.binding == host.context.binding && episode.bundleSha256 == admitted.bundleSha && !episode.recovered)
            val unit = ManagedLaneBrokerService.unit(plan,root,host.ownerUid.toInt(),host)
            val manager = PortableOwnerCommands(host).userSystemctl(host.context.generation, listOf("show",unit.name,
                "--property=Id,ActiveState,MainPID,FragmentPath,NeedDaemonReload","--no-pager")).run(20,8192)
            val fields = manager.output.trimEnd().lines().associate { line -> line.split('=',limit=2).let { require(it.size == 2); it[0] to it[1] } }
            require(manager.exitCode == 0 && fields["Id"] == unit.name && fields["MainPID"] == ProcessHandle.current().pid().toString() &&
                fields["FragmentPath"] == host.userUnits.resolve(unit.name).toString() && fields["NeedDaemonReload"] == "no") {
                "Managed helper is not the selected unit's original supervised PID"
            }
            val identity = identity(host,bundle,admitted.bundleSha)
            val ledger = NativeManagedIdentityLedger(root.resolve("managed/identity"),identity.routes)
            ledger.requireBound(plan,admitted.bundleSha)
            val authority = ManagedLaneIdentityAuthority(identity.transport,ledger,identity.reader::bearer,
                setOf(plan.lanes.first().subject),mapOf("managed-lane-agent" to "AGENT"),routes = identity.routes)
            ManagedLaneBrokerService.serve(plan,root,authority,identity.issuer,{ error("No portable project-key lane") },
                ManagedLaneInitialDelivery { selected, bearer, id ->
                    ManagedLaneRuntime.portable(host,selected).deliverBroker(selected.lanes.single { it.kind == ManagedLaneKind.PI },bearer,id)
                },host = host)
        }
    }
}

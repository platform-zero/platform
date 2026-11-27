package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Capacity admission only. Retained physical disk reservations remain charged in every phase;
 * admission neither mutates a fence nor turns an uncertain effect into an ACK. */
internal object PortableCapacityAdmission {
    private enum class Mode { PREPARE, INSTALL, RESTART, CAPTURE, VERIFY, IMPORT, RECOVERED_START }
    private data class Source(val host: PortableHostRuntime, val bundle: GenerationBundle, val terminal: PortableOwnerTerminal)

    fun admitPrepare(host: PortableHostRuntime, plan: AssemblyPlan,
        requireBoundBundle: (PortableHostRuntime, GenerationBundle) -> Unit): GenerationCapacity {
        require(plan.portableContext == host.context)
        return admit(host, plan.generation, plan.specs, null, requireBoundBundle, Mode.PREPARE)
    }

    fun admitInstall(host: PortableHostRuntime, target: GenerationBundle,
        requireBoundBundle: (PortableHostRuntime, GenerationBundle) -> Unit): GenerationCapacity =
        admit(host, target.request, target.members.map { it.spec }, target, requireBoundBundle, Mode.INSTALL)

    /** Capacity does not grant restart; caller still has to consume the original fenced terminal. */
    fun admitRestart(host: PortableHostRuntime, target: GenerationBundle,
        requireBoundBundle: (PortableHostRuntime, GenerationBundle) -> Unit): GenerationCapacity =
        admit(host, target.request, target.members.map { it.spec }, target, requireBoundBundle, Mode.RESTART)

    fun admitCapture(host: PortableHostRuntime, source: GenerationBundle, terminal: PortableOwnerTerminal,
        work: GenerationResources, verify: (PortableHostRuntime, GenerationBundle) -> Unit): GenerationCapacity =
        admit(host, source.request, source.members.map { it.spec }, source, verify, Mode.CAPTURE, Source(host, source, terminal), work)

    fun admitVerify(host: PortableHostRuntime, source: GenerationBundle, terminal: PortableOwnerTerminal,
        work: GenerationResources, verify: (PortableHostRuntime, GenerationBundle) -> Unit): GenerationCapacity =
        admit(host, source.request, source.members.map { it.spec }, source, verify, Mode.VERIFY, Source(host, source, terminal), work)

    /** No target directory, generated input hashes or synthetic target bundle is needed. */
    fun admitRestoreImport(targetHost: PortableHostRuntime, targetRequest: GenerationRequest, targetSpecs: List<PrivateDeploymentSpec>,
        sourceHost: PortableHostRuntime, source: GenerationBundle, terminal: PortableOwnerTerminal, work: GenerationResources,
        verify: (PortableHostRuntime, GenerationBundle) -> Unit): GenerationCapacity =
        admit(targetHost, targetRequest, targetSpecs, null, verify, Mode.IMPORT, Source(sourceHost, source, terminal), work)

    fun admitRecoveredStart(host: PortableHostRuntime, target: GenerationBundle,
        verify: (PortableHostRuntime, GenerationBundle) -> Unit): GenerationCapacity =
        admit(host, target.request, target.members.map { it.spec }, target, verify, Mode.RECOVERED_START)

    /** Call around the original per-process startup while the same owner retains its locks. */
    fun requireStartupHeadroom(host: PortableHostRuntime, request: GenerationRequest, nextWorkingMiB: Long): Pair<Long, Long> {
        host.requireOwner()
        host.requireOwnerLocks()
        require(request.portable == host.context.binding && request.id == host.context.generation &&
            request.store == RuntimeStore.CANONICAL_V2 && nextWorkingMiB in 0..1048576 &&
            request.memoryHeadroomMiB in 16384..1048576 && request.diskHeadroomMiB in 10240..10485760)
        val (mem, disk) = measure(host)
        require(mem >= Math.addExact(request.memoryHeadroomMiB, nextWorkingMiB) &&
            disk >= Math.addExact(request.diskHeadroomMiB, if (nextWorkingMiB == 0L) 0L else 512L)) {
            "Original portable process would cross protected startup capacity floors"
        }
        host.requireOwnerLocks()
        return mem to disk
    }

    private data class Retained(val host: PortableHostRuntime, val bundle: GenerationBundle, val action: String?, val importFenceId: String?)

    private fun admit(host: PortableHostRuntime, request: GenerationRequest, specs: List<PrivateDeploymentSpec>,
        target: GenerationBundle?, verify: (PortableHostRuntime, GenerationBundle) -> Unit, mode: Mode,
        source: Source? = null, work: GenerationResources = GenerationResources(0, 0, 0)): GenerationCapacity {
        val base = host.context.generationBase
        val store = RuntimeStore.CANONICAL_V2
        host.requireOwner()
        PortableHostRuntime.requireRootAncestors(host.context.dataRoot.parent)
        GenerationCapacityRegistry.portableDirectory(host.context.dataRoot, host.ownerUid, host.ownerGid)
        val pid = ProcessHandle.current().pid()
        val ticks = QuadletNativeLockProof.startTicks(pid)
        fun requireExclusion() {
            require(QuadletNativeLockProof.classifyForUid(pid, ticks, base.resolve("generation.lock"),
                base.parent.resolve("rss-controller.lock"), host.ownerUid) == QuadletOwnerProof.VERIFIED) {
                "Portable capacity admission requires held RSS and generation exclusion"
            }
        }
        requireExclusion()
        requireScope(host, request, specs)
        source?.let {
            require(it.host.context.bootstrap == host.context.bootstrap && it.host.context.policy == host.context.policy &&
                (it.host.context.generation != host.context.generation) == (mode == Mode.IMPORT))
            requireSourceTerminal(it)
        }
        if (source != null) {
            requireRecoveryWork(work)
            val copies = if (mode == Mode.VERIFY) 2 else 4
            require(work.diskMiB >= recoveryScratchMiB(source.bundle.request, copies)) {
                "Recovery scratch allowance does not cover the selected source state and copy count"
            }
        }
        if (mode == Mode.IMPORT) {
            require(specs.single().processes.none { it.oneShot } && Files.notExists(host.memberRoot, NOFOLLOW_LINKS) &&
                Files.notExists(host.context.memberBase.resolve("${host.member}.json"), NOFOLLOW_LINKS)) {
                "Prospective cold import cannot overwrite a member, manifest or initializer"
            }
        }
        if (mode == Mode.RECOVERED_START) host.requireOwnerLocks()
        val prospective = plan(host, request, specs)
        val entries = GenerationCapacityRegistry.portableGenerations(base, host)
        if (target == null) require(host.generationRoot !in entries) { "Prior portable preparation exists" }
        else require(host.generationRoot in entries) { "Portable INSTALL requires the actual sealed target" }
        val retained = entries.map { entry ->
            val bytes = ReleasePrivateFiles.read(entry.resolve("bundle.json"))
            val bundle = Json.decodeFromString<GenerationBundle>(bytes.decodeToString(throwOnInvalidSequence = true))
            val bound = requireNotNull(bundle.request.portable)
            val id = entry.fileName.toString()
            require(bound.siteId == host.context.policy.siteId && bound.generation == id)
            val selected = if (entry == host.generationRoot) host else PortableHostRuntime.from(PortableInstallContract.reopen(bound))
            require(selected.generationRoot == entry && selected.context.bootstrap == host.context.bootstrap &&
                selected.context.policy == host.context.policy)
            requireScope(selected, bundle.request, bundle.members.map { it.spec })
            require(bundle.memoryReservationMiB > 0)
            verify(selected, bundle)
            // A matching owner-writable JSON field is not a release verifier. The callback
            // must check the selected sealed command/source/image/input closure itself.
            val digest = ReleaseLocks.sha256(bytes)
            val start = entry.resolve("stage.intent.json")
            val action = if (Files.notExists(start, NOFOLLOW_LINKS)) null else {
                val intent = PortableOwnerEpisodes.read<GenerationIntent>(start, 8192)
                val expectedAction = if (bundle.recoverySourceKopia == null) "stage" else "restore-import"
                require(intent.bundleSha256 == digest && intent.action == expectedAction) {
                    "Foreign portable original stage/import reservation"
                }
                intent.action
            }
            val importFenceId = bundle.recoverySourceKopia?.let {
                require(action == "restore-import") { "Restored capacity requires original import reservation" }
                requireImportReceipt(selected, bundle, digest)
            }
            require(bundle.recoverySourceArchiveSha256 == null && bundle.ownedUpdate == null)
            if (entry == host.generationRoot) {
                require(bundle == target)
                when (mode) {
                    Mode.INSTALL -> require(action == null && importFenceId == null)
                    Mode.RESTART, Mode.CAPTURE, Mode.VERIFY -> require(action != null)
                    Mode.RECOVERED_START -> {
                        val fence = RuntimeMaintenance.read(host.memberRoot, bundle.members.single().runtimeFingerprint)
                        require(importFenceId != null && fence != null && fence.id == importFenceId &&
                            fence.reason == "restore" && fence.stageTarget == null &&
                            PortableOwnerEpisodes.list(entry).isEmpty()) { "Recovered START requires the unconsumed original import fence" }
                    }
                    Mode.PREPARE, Mode.IMPORT -> error("Prospective target already reserved")
                }
            }
            Retained(selected, bundle, action, importFenceId)
        }
        if (source != null) require(retained.single { it.host.context.binding == source.host.context.binding }.bundle == source.bundle)
        val charged = retained.filter { it.bundle.request.id != request.id }.fold(GenerationResources(0, 0, 0)) { acc, old ->
            val req = old.bundle.request
            val prior = plan(old.host, req, old.bundle.members.map { it.spec })
            acc + GenerationResources(maxOf(old.bundle.memoryReservationMiB,
                Math.addExact(maxOf(prior.install.memoryMiB, prior.steady.memoryMiB), GenerationManagedComponents.memoryReservationMiB(req))),
                Math.addExact(prior.stopped.diskMiB, GenerationManagedComponents.diskReservationMiB(req)), 0)
        }
        val auxiliary = GenerationResources(GenerationManagedComponents.memoryReservationMiB(request),
            GenerationManagedComponents.diskReservationMiB(request), 0)
        val commands = store.readbackCommands(host, 120)
        val lockSlots = selectedStoreSlots(host, commands, retained, source)
        val (mem, disk) = measure(host)
        val phase = when (mode) {
            Mode.CAPTURE, Mode.VERIFY -> GenerationPhase.BACKUP
            Mode.IMPORT -> GenerationPhase.RESTORE_IMPORT
            else -> GenerationPhase.INSTALL
        }
        val additional = if (phase in setOf(GenerationPhase.BACKUP, GenerationPhase.RESTORE_IMPORT))
            work + auxiliary.copy(memoryMiB = 0L) else auxiliary
        // A cold phase selects only plan.stopped. Do not promote an incremental
        // first-start estimate to a steady or recovered resident-memory estimate.
        val phasePlan = if (source == null) prospective else prospective.copy(incrementalFirstStart = false)
        val reservation = GenerationCapacityPlanner.phase(phasePlan, phase, work = additional, retained = charged,
            memoryHeadroomMiB = maxOf(request.memoryHeadroomMiB, source?.bundle?.request?.memoryHeadroomMiB ?: 0),
            diskHeadroomMiB = maxOf(request.diskHeadroomMiB, source?.bundle?.request?.diskHeadroomMiB ?: 0))
        GenerationCapacityPlanner.admit(reservation, mem, disk, lockSlots)
        requireExclusion()
        source?.let(::requireSourceTerminal)
        if (mode == Mode.RECOVERED_START) host.requireOwnerLocks()
        require(GenerationCapacityRegistry.portableGenerations(base, host) == entries) { "Portable generation registry changed" }
        return GenerationCapacity(mem, disk, lockSlots)
    }

    fun recoveryScratchMiB(request: GenerationRequest, copies: Int): Long =
        recoveryScratchMiB(request.recoveryStateReservationMiB ?: request.diskReservationMiB, copies)

    internal fun recoveryScratchMiB(stateMiB: Long, copies: Int): Long {
        require(copies in 2..4)
        val allIn = RecoveryCapsule.requiredScratchBytes(stateMiB, copies)
        return Math.subtractExact(allIn, RecoveryCapsule.PROTECTED_HEADROOM) / 1048576L
    }

    internal fun requireRecoveryWork(work: GenerationResources) {
        require(work.memoryMiB in 1024..1048576 && work.diskMiB in 1..10485760 && work.objectLocks in 1..4096) {
            "Explicit bounded recovery worker, scratch and object-lock allowance required"
        }
    }

    private fun requireSourceTerminal(source: Source) {
        val (host, bundle, terminal) = source
        host.requireOwnerLocks()
        val digest = ReleaseLocks.sha256(ReleasePrivateFiles.read(host.generationRoot.resolve("bundle.json")))
        val entry = PortableOwnerEpisodes.list(host.generationRoot).last()
        PortableOwnerEpisodes.predecessor(entry)
        val original = PortableOwnerEpisodes.read<PortableOwnerTerminal>(entry.directory.resolve("terminal.json"))
        require(terminal == original && original.schemaVersion == 1 && original.episode == entry.episode &&
            original.episode.bundleSha256 == digest && original.episode.binding == host.context.binding &&
            RuntimeMaintenance.read(host.memberRoot, bundle.members.single().runtimeFingerprint)?.id == original.fenceId) {
            "Recovery capacity requires the original retained STOP and selected terminal fence"
        }
    }

    private fun requireImportReceipt(host: PortableHostRuntime, bundle: GenerationBundle, digest: String): String {
        val root = host.generationRoot
        val receipt = requireNotNull(bundle.recoverySourceKopia)
        val snapshot = PortableOwnerEpisodes.read<KopiaSnapshotReceipt>(root.resolve("recovery.source.json"), 8192)
        KopiaGenerationStore.validate(snapshot)
        val intent = PortableOwnerEpisodes.read<Map<String, String>>(root.resolve("import.intent.json"), 8192)
        val outcome = PortableOwnerEpisodes.read<GenerationOutcome>(root.resolve("import.result.json"), 65536)
        require(snapshot == receipt && intent["action"] == "quadlet-cold-import-v1" &&
            intent["source"] == snapshot.generation && intent["sourceBundleSha256"] == snapshot.bundleSha256 &&
            intent["targetBundleSha256"] == digest && intent["snapshotId"] == snapshot.snapshotId &&
            intent["captureId"] == snapshot.id && outcome.action == "restore-import" && outcome.bundleSha256 == digest &&
            outcome.passed && outcome.failureType == null && outcome.fences.keys == setOf(host.member)) {
            "Unproved restored runtime resource reservation"
        }
        val fence = PortableOwnerEpisodes.read<MaintenanceFence>(root.resolve("quadlet-import-fence.result.json"), 8192)
        require(fence.reason == "restore" && fence.stageTarget == null &&
            fence.fingerprint == bundle.members.single().runtimeFingerprint && fence.id == outcome.fences.getValue(host.member))
        return fence.id
    }

    private fun measure(host: PortableHostRuntime): Pair<Long, Long> {
        val availableKiB = Files.newInputStream(Path.of("/proc/meminfo"), NOFOLLOW_LINKS).use { it.readNBytes(65537) }
            .also { require(it.size in 1..65536) }.decodeToString(throwOnInvalidSequence = true).lineSequence()
            .single { it.startsWith("MemAvailable:") }
        val mem = requireNotNull(Regex("MemAvailable:[ \\t]+([0-9]+)[ \\t]+kB").matchEntire(availableKiB))
            .groupValues[1].toLong() / 1024
        // Owner data and root-owned physical store are allowed to be on different mounts.
        val disk = listOf(host.context.dataRoot, host.canonicalGraphRoot).minOf { Files.getFileStore(it).usableSpace / 1048576 }
        return mem to disk
    }

    private fun requireScope(host: PortableHostRuntime, request: GenerationRequest, specs: List<PrivateDeploymentSpec>) {
        require(request.portable == host.context.binding && request.id == host.context.generation &&
            request.candidateSha256 == host.context.candidateSha256 && request.store == RuntimeStore.CANONICAL_V2 &&
            request.members.map { it.name } == listOf(host.member) && request.rssPlan?.portableInert != false)
        host.requireMember(specs.single())
    }

    private fun plan(host: PortableHostRuntime, request: GenerationRequest, specs: List<PrivateDeploymentSpec>) =
        GenerationCapacityPlanner.plan(specs, request.diskReservationMiB, request.workingBudget, host.context)

    /** Invoke whole-store inspections even for an empty registry. A complete name/label/CID
     * match charges objects to the original run, not merely to their name prefix. */
    private fun selectedStoreSlots(host: PortableHostRuntime, commands: RuntimeCommands, retained: List<Retained>, source: Source?): Long {
        val store = RuntimeStore.CANONICAL_V2
        val nativeOwners = retained.filter { it.action != null }.associateBy { it.host.member }
        val owners = nativeOwners.values.map { old ->
            val pin = old.bundle.members.single()
            RuntimeCapacityCensus.Member(pin.spec, pin.runtimeFingerprint)
        }
        val observedSourceCids = mutableSetOf<String>()
        val slots = censusStore(store.graph(host), store.run(host), commands, owners) { container ->
            val entry = nativeOwners.getValue(container.member)
            val pin = entry.bundle.members.single()
            val p = pin.spec.processes.single { container.name == "p0v3-live-${pin.spec.name}-${it.id}" }
            if (source != null && entry.host.context.binding == source.host.context.binding) {
                require(container.state == "exited" && source.terminal.stoppedCids[p.id] == container.cid) {
                    "Selected recovery source is not quiescent at its original CID"
                }
                observedSourceCids += container.cid
            }
            if (entry.importFenceId != null) require(PortableOwnerEpisodes.list(entry.host.generationRoot).isNotEmpty()) {
                "Unstarted imported reservation cannot own a daemon CID"
            }
            val path = PortableOwnerEpisodes.path(entry.host.generationRoot,
                "quadlet-launch-${pin.spec.name}-${p.id}.result", pin.spec.name, p.id, !p.oneShot)
            val launch = Json.decodeFromString<QuadletLaunchResult>(ReleasePrivateFiles.read(path, 8192)
                .decodeToString(throwOnInvalidSequence = true))
            requireOriginalPortableLaunch(entry.host, pin.spec, p, launch, pin.runtimeFingerprint)
            require(launch.containerId == container.cid) { "Selected native census changed original CID" }
        }
        source?.let {
            val spec = it.bundle.members.single().spec
            val selectedNotebook = NotebookSelectedGraph.selected(it.host.generationRoot, spec)
            val physicallyRetained = spec.processes.filterNot { p -> selectedNotebook && p.id in setOf("alice", "bob") }
            require(observedSourceCids == physicallyRetained.map { p -> it.terminal.stoppedCids.getValue(p.id) }.toSet()) {
                "Selected recovery source census lacks original stopped CIDs or still contains a retired notebook"
            }
        }
        return slots
    }

    /** Fixture seam: actual admission always supplies the pinned selected-store transport. */
    internal fun censusStore(graph: String, run: String, commands: RuntimeCommands,
        owners: List<RuntimeCapacityCensus.Member>, requireOriginal: (RuntimeCapacityCensus.Container) -> Unit): Long {
        val store = RuntimeStore.CANONICAL_V2
        fun read(args: List<String>): String = commands.run(args).let {
            require(it.exitCode == 0 && it.output.length <= 2_000_000) { "Selected portable object census unavailable" }
            it.output
        }
        val info = Json.parseToJsonElement(read(listOf("info", "--format", "json"))).jsonObject
        val observedStore = info.getValue("store").jsonObject
        val locks = info.getValue("host").jsonObject["freeLocks"]
        require(observedStore.getValue("graphRoot").jsonPrimitive.content == graph &&
            observedStore.getValue("runRoot").jsonPrimitive.content == run && (locks == null || locks == JsonNull)) {
            "Selected portable file-lock store required"
        }
        val census = RuntimeCapacityCensus { selected -> require(selected == store); commands }
        val observed = census.snapshot(store)
        val cids = objectNames(read(listOf("ps", "-aq", "--no-trunc")))
        val pods = objectNames(read(listOf("pod", "ps", "-q", "--no-trunc")))
        val volumes = objectNames(read(listOf("volume", "ls", "-q")))
        val networks = objectNames(read(listOf("network", "ls", "--format", "{{.Name}}")))
        val secrets = objectNames(read(listOf("secret", "ls", "--format", "{{.Name}}")))
        val allowedVolumes = mutableSetOf<String>()
        val allowedNetworks = mutableSetOf<String>()
        val allowedSecrets = mutableSetOf<String>()
        for ((spec, _) in owners) {
            val prefix = "p0v3-live-${spec.name}-"
            allowedVolumes += spec.volumes.map { prefix + "volume-" + it.id }
            allowedNetworks += spec.networks.map { prefix + it }
            allowedSecrets += spec.processes.flatMap { p -> p.files.map { prefix + "file-" + it.file } }
        }
        require(completeContainerCensus(owners, observed, cids) && pods.isEmpty() &&
            allowedVolumes.containsAll(volumes) && allowedNetworks.containsAll(networks - "podman") &&
            allowedSecrets.containsAll(secrets)) { "Unaccounted object in selected portable runtime store" }
        if ("podman" in networks) {
            // The built-in bridge is the only unowned network accepted in an empty store.
            val bridge = Json.parseToJsonElement(read(listOf("network", "inspect", "podman")))
            requirePortableDefaultBridge(bridge)
        }
        observed.forEach(requireOriginal)
        return (RuntimeLockBudget.ISOLATED_OBJECT_LIMIT - cids.size - pods.size - volumes.size).coerceAtLeast(0)
    }

    internal fun completeContainerCensus(owners: List<RuntimeCapacityCensus.Member>,
        observed: List<RuntimeCapacityCensus.Container>, ids: Set<String>): Boolean =
        observed.map { it.cid }.toSet() == ids && observed.size == ids.size &&
            GenerationRuntime.selectedNativeContainers(owners, observed)

    internal fun objectNames(text: String): Set<String> {
        require(text.length <= 1048576)
        val rows = text.lineSequence().filter { it.isNotEmpty() }.take(4097).toList()
        require(rows.size <= 4096 && rows.toSet().size == rows.size &&
            rows.all { it.matches(Regex("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}")) }) { "Ambiguous portable object inventory" }
        return rows.toSet()
    }

    private fun requirePortableDefaultBridge(element: kotlinx.serialization.json.JsonElement) {
        val array = element as kotlinx.serialization.json.JsonArray
        val bridge = array.single().jsonObject
        val subnet = (bridge.getValue("subnets") as kotlinx.serialization.json.JsonArray).single().jsonObject
        require(bridge.getValue("name").jsonPrimitive.content == "podman" &&
            bridge.getValue("driver").jsonPrimitive.content == "bridge" &&
            subnet.getValue("subnet").jsonPrimitive.content == "10.204.0.0/24" &&
            bridge["labels"].let { it == null || it == JsonNull || it.jsonObject.isEmpty() }) {
            "Unrecognized portable default bridge"
        }
    }
}

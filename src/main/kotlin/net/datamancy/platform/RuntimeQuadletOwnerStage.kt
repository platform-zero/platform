package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

@Serializable internal data class QuadletStageFailureObservation(val schemaVersion: Int = 1,
    val bundleSha256: String, val member: String, val phase: String, val failureClass: String,
    val systemdObservation: QuadletSystemdServingObservation? = null,
    val originalStartAuthorized: Boolean = false, val lastReadinessProbe: String? = null,
    /** Taken at stage failure, not a retroactive claim about the first helper denial. */
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val postFailureOwnerProofCategory: QuadletOwnerProof? = null)
@Serializable internal data class QuadletMemberStart(val schemaVersion: Int = 1, val bundleSha256: String,
    val member: String, val process: String, val installedAuditSha256: String, val containerId: String,
    val status: RuntimeStatus)
/** Point-in-time host availability, NOT process RSS or an original lifecycle ACK. */
@Serializable internal data class QuadletStartupHeadroom(val schemaVersion: Int = 1,
    val bundleSha256: String, val member: String, val process: String, val whenObserved: String,
    val memAvailableMiB: Long, val usableDiskMiB: Long, val protectedMemoryFloorMiB: Long,
    val protectedDiskFloorMiB: Long, val nextCeilingPlusOwnerMarginMiB: Long,
    val reservedAuxiliaryMiB: Long, val workingEnvelopeSha256: String,
    val originalContainerId: String? = null)

/** Only an actual native STOP acknowledgement enters the prior-stop snapshot. Capture
 * eligibility is advisory: an ordinary observer failure cannot veto native shutdown. */
internal class PortableProcessStopObservers(
    private val beforeProcessStop: ((RuntimeProcess, String, Map<String, QuadletStopResult>) -> Unit)?,
    private val afterProcessStop: ((RuntimeProcess, QuadletStopResult) -> Unit)?,
    private val requireOwnerLocks: () -> Unit,
) {
    private val acknowledged = linkedMapOf<String, QuadletStopResult>()

    fun before(process: RuntimeProcess, originalCid: String) {
        beforeProcessStop?.let { observer -> readOnly { observer(process, originalCid, acknowledged.toMap()) } }
    }

    fun after(process: RuntimeProcess, result: QuadletStopResult) {
        // An already-exited CID can complete ordinary STOP, but does not provide an
        // original native stop acknowledgement for the capture observation boundary.
        if (!result.nativeStopAcknowledged) return
        acknowledged[process.id] = result
        afterProcessStop?.let { observer -> readOnly { observer(process, result) } }
    }

    private fun readOnly(observe: () -> Unit) {
        requireOwnerLocks()
        try { observe() } catch (failure: Exception) {
            if (failure is InterruptedException || Thread.currentThread().isInterrupted) throw failure
            // The capture consumer must require separate positive evidence for this exact episode.
        }
        requireOwnerLocks()
    }
}

/** In-process, detached-only transport. In particular systemd dispatch must invoke the
 * real unit helpers with the supplied delegation; callers do not return receipt bytes. */
internal class PortableJoinedOwnerNative(
    val installed: (PrivateDeploymentSpec, RuntimeProcess) -> String,
    val delegation: ((GenerationBundle) -> Unit) -> RuntimeQuadletDelegation,
    val systemd: (RuntimeQuadletDelegation) -> QuadletUnitManager,
    val store: RuntimeCommands,
    val readiness: (PrivateDeploymentSpec, RuntimeProcess, QuadletLaunchResult, String) -> RuntimeStatus,
    val requireServing: (PrivateDeploymentSpec, RuntimeProcess, QuadletLaunchResult, String) -> Unit,
    val requireTerminalUnit: (PrivateDeploymentSpec, RuntimeProcess) -> Unit,
    val available: () -> GenerationCapacity,
)

internal fun requirePrincipalBaoStartAcks(root: Path, expected: String, member: String, phase: FragmentPhase) {
    val services = if (phase == FragmentPhase.INSTALL) listOf("bao", "keycloak", "caddy") else listOf("bao")
    val digest = Regex("[a-f0-9]{64}")
    for (service in services) {
        val start = Json.decodeFromString<QuadletMemberStart>(ReleasePrivateFiles.read(root.resolve(
            "quadlet-member-$member-$service.result.json"), 8192).decodeToString(throwOnInvalidSequence = true))
        require(start.schemaVersion == 1 && start.bundleSha256 == expected && start.member == member &&
            start.process == service && start.status == RuntimeStatus(service, "running", null) &&
            digest.matches(start.containerId) && digest.matches(start.installedAuditSha256)) {
            "Missing or foreign original readiness ACK for $service"
        }
    }
}

internal fun quadletReadinessBudgetSeconds(process: RuntimeProcess): Long =
    if (process.id == "grafana") 300 else 90

/** Actual owner-side systemd actuator. Caller holds RSS/generation/member exclusion from
 * before capacity admission until final readback, including every StartUnit/StopUnit wait.
 * No PrivateDeployment.apply, Podman run, enable, restart or remove is invoked here.
 */
internal class RuntimeQuadletOwnerStage(private val generationRoot: Path, private val runtimeRoot: Path,
    private val generationBase: Path = GenerationRuntime.BASE,
    private val installed: (PrivateDeploymentSpec, RuntimeProcess) -> String = { spec, p ->
        RuntimeQuadletInstalledAudit().audit(spec, p)
    }, private val manager: QuadletUnitManager = RuntimeQuadletSystemd,
    private val resources: (PrivateDeploymentSpec, String, Map<String, String>) -> Unit = { spec, fp, hashes ->
        RuntimeQuadletResources(generationRoot, runtimeRoot).provision(spec, fp, hashes)
    }, private val ready: (PrivateDeploymentSpec, RuntimeProcess, String) -> RuntimeStatus = { spec, p, cid ->
        // A first-use Grafana volume can spend >90s on its original SQLite schema
        // migrations while the CID remains running and kernel-confined. Keep the
        // same original StartUnit and its exact HTTP /api/health barrier; do not
        // convert a migration log or a container liveness check into readiness.
        RuntimeQuadletReadiness.waitFor(spec, p, cid,
            durationSeconds = quadletReadinessBudgetSeconds(p))
    },
    private val initializerCommands: (PrivateDeploymentSpec) -> RuntimeCommands = { spec ->
        PrivateRootfulCommands(30, spec.store)
    }, private val systemdServing: (String, String, RuntimeStore) -> Unit = RuntimeQuadletSystemd::requireServing,
    private val beforeProcessStart: (RuntimeProcess) -> Unit = {},
    private val afterPrincipalBaoReadiness: ((FragmentPhase) -> Unit)? = null,
    private val portableServing: ((PrivateDeploymentSpec, RuntimeProcess, QuadletLaunchResult, String) -> Unit)? = null,
    private val portableReady: ((PrivateDeploymentSpec, RuntimeProcess, QuadletLaunchResult, String) -> RuntimeStatus)? = null,
    private val portableHost: PortableHostRuntime? = null,
    private val portableDelegation: RuntimeQuadletDelegation? = null,
    private val joinedNative: PortableJoinedOwnerNative? = null) {
    companion object {
        /** Native admission and complete notebook/private ingress custody are prerequisites
         * at the outer retained owner, not implied by this stage adapter. */
        fun portable(selected: PortableOwnedInstall,bundle: GenerationBundle,
            beforeProcessStart: (RuntimeProcess) -> Unit,afterPrincipalBaoReadiness: (FragmentPhase) -> Unit,
            verifyBoundBundle: (GenerationBundle) -> Unit = selected::requireBoundBundle): RuntimeQuadletOwnerStage {
            return selectedStage(selected.host, bundle, beforeProcessStart, afterPrincipalBaoReadiness, verifyBoundBundle, null)
        }

        internal fun detachedFixture(host: PortableHostRuntime, bundle: GenerationBundle,
            beforeProcessStart: (RuntimeProcess) -> Unit, afterPrincipalBaoReadiness: (FragmentPhase) -> Unit,
            verifyBoundBundle: (GenerationBundle) -> Unit, native: PortableJoinedOwnerNative): RuntimeQuadletOwnerStage {
            require(host.context.detachedFixture && bundle.request.baoBootstrapOperation == null &&
                bundle.members.single().spec.processes.none { it.id in setOf("bao", "keycloak", "caddy") })
            return selectedStage(host, bundle, beforeProcessStart, afterPrincipalBaoReadiness, verifyBoundBundle, native)
        }

        private fun selectedStage(host: PortableHostRuntime, bundle: GenerationBundle,
            beforeProcessStart: (RuntimeProcess) -> Unit, afterPrincipalBaoReadiness: (FragmentPhase) -> Unit,
            verifyBoundBundle: (GenerationBundle) -> Unit, native: PortableJoinedOwnerNative?): RuntimeQuadletOwnerStage {
            val spec = bundle.members.single().spec
            host.requireOwnerLocks()
            require(host.context.detachedFixture == (native != null))
            if (native != null) require(spec.networks == listOf("net") && spec.volumes.isEmpty() &&
                spec.processes.all { it.networks == listOf("net") && it.files.isEmpty() && it.volumes.isEmpty() }) {
                "Detached stage requires exactly the default network and no volumes or secrets"
            }
            val delegate = if (native == null) RuntimeQuadletDelegation.portable(host, verifyBoundBundle)
                else native.delegation(verifyBoundBundle).also { it.requirePortableHost(host) }
            val nativeResources = if (native == null) RuntimeQuadletResources.portable(host)
                else RuntimeQuadletResources(host.generationRoot, host.context.memberBase, native.store, host,
                    detachedNetworkCreate = native.store)
            val serving = PortableOwnerReadback(host)
            return RuntimeQuadletOwnerStage(host.generationRoot,host.context.memberBase,host.context.generationBase,
                installed = native?.installed ?: RuntimeQuadletInstalledAudit(host = host)::audit,
                manager = native?.systemd?.invoke(delegate) ?: PortableOwnerCommands(host).actuator(spec,delegate),
                resources = { member,fp,pins -> nativeResources.provision(member,fp,pins) },
                initializerCommands = { member -> native?.store ?: member.store.readbackCommands(host) },
                beforeProcessStart = beforeProcessStart, afterPrincipalBaoReadiness = afterPrincipalBaoReadiness,
                portableReady = native?.readiness ?: { member,p,launch,fp -> RuntimeQuadletReadiness.waitForPortable(host,member,p,launch,fp,
                    quadletReadinessBudgetSeconds(p)) }, portableServing = native?.requireServing ?: { member,p,launch,fp ->
                    serving.requireServing(member,p,launch,fp)
                    Unit
                },portableHost = host,portableDelegation = delegate, joinedNative = native)
        }
    }
    private val json = Json { encodeDefaults = true }
    private fun unit(spec: PrivateDeploymentSpec,p: RuntimeProcess): String {
        require(spec.fragmentBinding?.portable == portableHost?.context?.binding)
        return portableHost?.let { RuntimeQuadlets.unit(spec,p,it) } ?: RuntimeQuadlets.unit(spec,p)
    }
    private fun effects(): Path = PortableOwnerEpisodes.effectRoot(generationRoot, portableHost != null)
    private fun restarted(): Boolean = portableHost != null && PortableOwnerEpisodes.current(generationRoot).episode.ordinal > 1
    private fun rendered(spec: PrivateDeploymentSpec): RuntimeQuadletBundle =
        portableHost?.let { RuntimeQuadlets.render(spec, it) } ?: RuntimeQuadlets.render(spec)
    private fun delegation(): RuntimeQuadletDelegation = portableDelegation
        ?: RuntimeQuadletDelegation(generationRoot,runtimeRoot,generationBase,installed = installed)

    /** Stop exactly the graph-owned original notebook service while the serving
     * generation owner retains its native generation and member locks. The parent
     * episode actuator consumes the original helper result; no STOP retry exists.
     */
    fun stopOriginalNotebook(bundle: GenerationBundle, expected: String, pin: GenerationPin,
        user: String): QuadletStopResult {
        require(NotebookSelectedGraph.selected(generationRoot,pin.spec) && user in setOf("alice","bob") &&
            bundle.members.singleOrNull() == pin &&
            ReleaseLocks.sha256(ReleasePrivateFiles.read(generationRoot.resolve("bundle.json"))) == expected)
        val p = pin.spec.processes.single { it.id == user }
        val start = json.decodeFromString<QuadletMemberStart>(ReleasePrivateFiles.read(
            effects().resolve("quadlet-member-${pin.spec.name}-$user.result.json"),8192)
            .decodeToString(throwOnInvalidSequence=true))
        require(start.bundleSha256 == expected && start.member == pin.spec.name && start.process == user)
        delegation().begin(bundle.request.id,expected,pin.spec,p,"stop",pin.runtimeFingerprint)
        manager.change("stop","${unit(pin.spec,p)}.service")
        val path = effects().resolve("quadlet-stop-${pin.spec.name}-$user.result.json")
        val stop = json.decodeFromString<QuadletStopResult>(ReleasePrivateFiles.read(path,8192)
            .decodeToString(throwOnInvalidSequence=true))
        require(stop.stopped && stop.containerId == start.containerId &&
            stop.intentSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(effects().resolve(
                "quadlet-stop-${pin.spec.name}-$user.intent.json"),8192)))
        return stop
    }
    /** Controller retains both locks through the entire serving episode. StopUnit is
     * single-use for each retained CID; missing native ACK remains uncertain and fenced.
     */
    fun stop(bundle: GenerationBundle, expected: String, pin: GenerationPin,
        beforeProcessStop: ((RuntimeProcess, String, Map<String, QuadletStopResult>) -> Unit)? = null,
        afterProcessStop: ((RuntimeProcess, QuadletStopResult) -> Unit)? = null): Map<String, String> {
        val observers = if (beforeProcessStop == null && afterProcessStop == null) null else {
            val host = requireNotNull(portableHost) { "STOP observation is portable only" }
            PortableProcessStopObservers(beforeProcessStop, afterProcessStop) { host.requireOwnerLocks() }
        }
        require(bundle.members.singleOrNull() == pin && expected.matches(Regex("[a-f0-9]{64}")) &&
            ReleaseLocks.sha256(ReleasePrivateFiles.read(generationRoot.resolve("bundle.json"))) == expected)
        val spec = pin.spec
        val delegated = delegation()
        val stopped = linkedMapOf<String, String>()
        fun stopOne(p: RuntimeProcess): String? {
            if (restarted() && p.oneShot) {
                val original = PortableOwnerEpisodes.read<QuadletStopResult>(generationRoot.resolve(
                    "quadlet-stop-${spec.name}-${p.id}.result.json"), 8192)
                require(original.stopped)
                return original.containerId
            }
            if (p.id in setOf("alice","bob") && NotebookSelectedGraph.selected(generationRoot,spec)) {
                val episodes = NotebookLifecycleEpisodes(generationRoot,spec.name,p.id,
                    rendered(spec).specSha256,p.memoryMiB)
                if (portableHost != null) require(episodes.active() == null) { "Notebook episode must terminalize before graph STOP" }
                val past = episodes.completed()
                if (past.isNotEmpty()) {
                    require(past.last().second.releasedWorkingReservationMiB == p.memoryMiB)
                    return past.last().second.nativeContainerId
                }
            }
            val start = effects().resolve("quadlet-member-${spec.name}-${p.id}.result.json")
            if (!Files.exists(start, NOFOLLOW_LINKS)) {
                require(portableHost == null) { "Original portable member START acknowledgement missing for ${p.id}" }
                return null
            }
            val original = json.decodeFromString<QuadletMemberStart>(ReleasePrivateFiles.read(start, 8192)
                .decodeToString(throwOnInvalidSequence = true))
            require(original.member == spec.name && original.process == p.id &&
                original.bundleSha256 == expected)
            if (portableHost != null) {
                portableHost.requireOwnerLocks()
                val launch = PortableOwnerEpisodes.read<QuadletLaunchResult>(delegated.effectPath(
                    "quadlet-launch-${spec.name}-${p.id}.result", spec.name, p.id), 8192)
                requireOriginalPortableLaunch(portableHost, spec, p, launch, pin.runtimeFingerprint)
                require(original.schemaVersion == 1 && original.containerId == launch.containerId)
                val inspection = joinedNative?.store?.run(listOf("container", "inspect", "p0v3-live-${spec.name}-${p.id}"))
                    ?: PortableOwnerCommands(portableHost).inspect(spec, p).run()
                require(inspection.exitCode == 0)
                val native = Json.parseToJsonElement(inspection.output).jsonArray.single().jsonObject
                val config = native.getValue("Config").jsonObject
                val labels = config.getValue("Labels").jsonObject
                val state = native.getValue("State").jsonObject
                val status = state.getValue("Status").jsonPrimitive.content
                require(native.getValue("Id").jsonPrimitive.content == launch.containerId &&
                    native.getValue("Name").jsonPrimitive.content == "p0v3-live-${spec.name}-${p.id}" &&
                    native.getValue("Image").jsonPrimitive.content.removePrefix("sha256:") == p.imageId &&
                    config.getValue("Image").jsonPrimitive.content == p.image &&
                    labels.getValue("io.p0v3.private-deployment").jsonPrimitive.content == spec.name &&
                    labels.getValue("io.p0v3.runtime-fingerprint").jsonPrimitive.content == pin.runtimeFingerprint &&
                    status in setOf("running", "exited") &&
                    state.getValue("Running").jsonPrimitive.content == (status == "running").toString()) {
                    "Selected native STOP target no longer matches original CID"
                }
            }
            observers?.before(p, original.containerId)
            delegated.begin(bundle.request.id, expected, spec, p, "stop", pin.runtimeFingerprint)
            manager.change("stop", "${unit(spec,p)}.service")
            val outcome = effects().resolve("quadlet-stop-${spec.name}-${p.id}.result.json")
            // A successful StopUnit return is not the helper's original native ACK. The
            // container may already have exited, or ExecStopPost may have failed after
            // StopUnit. Do not let an unhelpful NoSuchFileException suggest a safe retry.
            require(Files.exists(outcome, NOFOLLOW_LINKS)) {
                "Original stop result absent for ${p.id}; native effect uncertain, retain intent and fence; do not replay"
            }
            val result = json.decodeFromString<QuadletStopResult>(ReleasePrivateFiles.read(outcome, 8192)
                .decodeToString(throwOnInvalidSequence = true))
            require(result.schemaVersion == 1 && result.stopped && result.containerId == original.containerId &&
                result.intentSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(effects().resolve(
                    "quadlet-stop-${spec.name}-${p.id}.intent.json"), 8192))) {
                "Stopped unit lacks original retained-CID result"
            }
            observers?.after(p, result)
            return result.containerId
        }
        var firstFailure: Exception? = null
        for (p in PrivateDeployment.validate(spec, portableHost?.context).asReversed()) {
            try { stopOne(p)?.let { stopped[p.id] = it } } catch (failure: Exception) {
                if (portableHost == null || failure is InterruptedException || Thread.currentThread().isInterrupted) {
                    firstFailure?.takeIf { it !== failure }?.let(failure::addSuppressed)
                    throw failure
                }
                // One uncertain STOP does not authorize replay, nor stop any replacement CID.
                // Continue the reverse pass only for other independently proven originals.
                val prior = firstFailure
                if (prior == null) firstFailure = failure else if (prior !== failure) prior.addSuppressed(failure)
            }
        }
        firstFailure?.let { throw it }
        require(stopped.size == spec.processes.size) { "Incomplete controlled systemd stop" }
        return stopped
    }
    private fun requirePortableHeadroom(request: GenerationRequest, nextWorkingMiB: Long) {
        val host = portableHost ?: return
        val native = joinedNative
        if (native == null) PortableCapacityAdmission.requireStartupHeadroom(host, request, nextWorkingMiB)
        else {
            host.requireOwnerLocks()
            val measured = native.available()
            require(request.memoryHeadroomMiB in 16384..1048576 && request.diskHeadroomMiB in 10240..10485760 &&
                nextWorkingMiB in 0..1048576 && measured.availableMemoryMiB >= Math.addExact(request.memoryHeadroomMiB, nextWorkingMiB) &&
                measured.usableDiskMiB >= Math.addExact(request.diskHeadroomMiB, if (nextWorkingMiB == 0L) 0L else 512L))
        }
    }

    private fun requireFreshStartupHeadroom(request: GenerationRequest, nextWorkingMiB: Long): Pair<Long,Long> {
        require(request.store == RuntimeStore.CANONICAL_V2 && nextWorkingMiB in 0..1048576)
        val row = Files.readAllLines(Path.of("/proc/meminfo")).single { it.startsWith("MemAvailable:") }
            .trim().split(Regex("\\s+"))
        require(row.size == 3 && row[2] == "kB")
        val available = row[1].toLong() / 1024
        val usable = Files.getFileStore(runtimeRoot).usableSpace / 1048576
        require(available >= Math.addExact(request.memoryHeadroomMiB,nextWorkingMiB) &&
            usable >= Math.addExact(request.diskHeadroomMiB,
                if (nextWorkingMiB == 0L) 0L else 512L)) {
            "Serialized native process start would violate protected memory/disk headroom"
        }
        return available to usable
    }

    fun stage(bundle: GenerationBundle, expected: String, pin: GenerationPin): List<RuntimeStatus> {
        require(bundle.members.contains(pin) && bundle.request.id == pin.member.name.take(14) &&
            expected.matches(Regex("[a-f0-9]{64}")) && generationRoot ==
            generationBase.resolve(bundle.request.id) &&
            ReleaseLocks.sha256(ReleasePrivateFiles.read(generationRoot.resolve("bundle.json"))) == expected &&
            pin.spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2 &&
            pin.spec.store == RuntimeStore.CANONICAL_V2 &&
            bundle.recoverySourceArchiveSha256 == null &&
            (bundle.recoverySourceKopia == null || (bundle.ownership == null && pin.spec.processes.none { it.oneShot }))) {
            "Only sealed owned Quadlet generation may run installed units"
        }
        val spec = pin.spec
        require(bundle.request.portable == spec.fragmentBinding?.portable && bundle.request.portable == portableHost?.context?.binding &&
            listOf(portableServing,portableReady,portableDelegation).all { (it == null) == (portableHost == null) } &&
            (portableHost == null || generationRoot == portableHost.context.generationRoot &&
                runtimeRoot == portableHost.context.memberBase && generationBase == portableHost.context.generationBase)) {
            "Portable startup requires the selected original owner readback adapter"
        }
        fun requireActivation() {
            if (portableHost!=null) portableHost.requireOwnerLocks()
            else if (generationBase==GenerationRuntime.BASE && runtimeRoot==PrivateDeployment.BASE) {
                val pid=ProcessHandle.current().pid()
                require(QuadletNativeLockProof.classify(pid,QuadletNativeLockProof.startTicks(pid),generationBase.resolve("generation.lock"),
                    runtimeRoot.resolve(spec.name).resolve("runtime.lock"))==QuadletOwnerProof.VERIFIED) {
                    "Installation activation requires both original owner locks"
                }
            }
            PrivateNetworkRetirement.requireActivationAllowed(generationRoot)
        }
        requireActivation()
        // Detached reduced members keep the real portable wire recipe and cannot
        // claim principal-Bao effects or proof. The full recipe check is unchanged
        // for every native stage entry point.
        val principalBaoPhase = if (joinedNative == null) GenerationRuntime.quadletPrincipalBaoPhase(bundle, pin) else null
        require(principalBaoPhase == null || afterPrincipalBaoReadiness != null) {
            "Principal Bao requires its original retained-owner readiness hook"
        }
        val memberRoot = runtimeRoot.resolve(spec.name)
        ReleasePrivateFiles.directory(memberRoot)
        require(!Files.exists(memberRoot.resolve("runtime.owner"), NOFOLLOW_LINKS) &&
            RuntimeMaintenance.read(memberRoot, pin.runtimeFingerprint) == null)
        // Audit the complete unit set before any resource or process effect. A partial
        // installed bundle cannot run its first initializer.
        if (portableHost == null) spec.processes.forEach { installed(spec, it) }
        else {
            val installPath = generationRoot.resolve("quadlet-install-${spec.name}.intent.json")
            val install = PortableOwnerEpisodes.read<QuadletInstallIntent>(installPath, 262144)
            val result = PortableOwnerEpisodes.read<QuadletInstallResult>(generationRoot.resolve(
                "quadlet-install-${spec.name}.result.json"), 65536)
            val render = RuntimeQuadlets.render(spec, portableHost)
            val files = render.files.mapKeys { portableHost.quadletDestination(it.key).toString() }
                .mapValues { ReleaseLocks.sha256(it.value.encodeToByteArray()) }
            require(install.schemaVersion == 1 && install.generation == bundle.request.id && install.member == spec.name &&
                (install.ownerPid ?: 0L) > 1 && (install.ownerStartTicks ?: 0L) > 0 && install.bundleSha256 == expected &&
                install.specSha256 == render.specSha256 && install.filesSha256 == files && install.stagedDestinations == files.keys.toList() &&
                result.schemaVersion == 1 && result.intentSha256 == ReleaseLocks.sha256(ReleasePrivateFiles.read(installPath, 262144)) &&
                result.installedAuditSha256.keys == spec.processes.map { it.id }.toSet()) { "Incomplete original portable installation" }
            spec.processes.forEach { require(installed(spec, it) == result.installedAuditSha256.getValue(it.id)) }
        }
        if (restarted()) {
            val host = requireNotNull(portableHost)
            val audit = if (joinedNative == null) RuntimeQuadletResources.portable(host)
                else RuntimeQuadletResources(generationRoot, runtimeRoot, joinedNative.store, host,
                    detachedNetworkCreate = joinedNative.store)
            audit.auditProvisioned(spec, pin.runtimeFingerprint, pin.inputHashes)
        }
        else if (bundle.recoverySourceKopia == null) resources(spec, pin.runtimeFingerprint, pin.inputHashes)
        else {
            val snapshot = requireNotNull(bundle.recoverySourceKopia)
            val imported = json.decodeFromString<GenerationOutcome>(ReleasePrivateFiles.read(
                generationRoot.resolve("import.result.json"), 8192).decodeToString())
            val receipt = json.decodeFromString<KopiaSnapshotReceipt>(ReleasePrivateFiles.read(
                generationRoot.resolve("recovery.source.json"), 8192).decodeToString())
            val volumes = json.decodeFromString<List<QuadletColdImportVolumeResult>>(ReleasePrivateFiles.read(
                generationRoot.resolve("quadlet-import-member.result.json"), 65536).decodeToString())
            require(imported.action == "restore-import" && imported.bundleSha256 == expected && imported.passed &&
                receipt == snapshot && volumes.map { it.volume } == spec.volumes.map { it.id } &&
                volumes.all { it.member == spec.name && it.fingerprint == pin.runtimeFingerprint &&
                    it.originalArchiveSha256.matches(Regex("[a-f0-9]{64}")) && it.entries > 0 }) {
                "Recovered target lacks its original native volume import and Kopia lineage"
            }
            (portableHost?.let { RuntimeQuadletResources.portable(it) } ?: RuntimeQuadletResources(generationRoot, runtimeRoot))
                .auditProvisioned(spec, pin.runtimeFingerprint, pin.inputHashes)
        }
        val daemonEnvironment = memberRoot.resolve("runtime.quadlet.env")
        val envBytes = "P0_RUNTIME_FINGERPRINT=${pin.runtimeFingerprint}\n".toByteArray()
        if (Files.exists(daemonEnvironment, NOFOLLOW_LINKS)) {
            require(ReleasePrivateFiles.read(daemonEnvironment, 8192).contentEquals(envBytes)) {
                "Changed daemon Quadlet environment"
            }
        } else ReleasePrivateFiles.save(daemonEnvironment, envBytes)
        val ledger = RuntimeQuadletInitializer(generationRoot, spec, pin.runtimeFingerprint, runtimeRoot, portableHost)
        val delegated = delegation()
        val statuses = mutableListOf<RuntimeStatus>()
        var phase = "before-unit-start"
        try {
            for (p in PrivateDeployment.validate(spec,portableHost?.context)) {
                if (restarted() && p.oneShot) {
                    require(ledger.completed(p.id)) { "Restart cannot rerun an original initializer" }
                    statuses += RuntimeStatus(p.id, "completed", 0)
                    continue
                }
                if (restarted() && p.id in setOf("alice", "bob") && NotebookSelectedGraph.selected(generationRoot, spec)) {
                    statuses += RuntimeStatus(p.id, "stopped", null)
                    continue
                }
                requireActivation()
                beforeProcessStart(p)
                val original = effects().resolve("quadlet-member-${spec.name}-${p.id}.intent.json")
                val completed = effects().resolve("quadlet-member-${spec.name}-${p.id}.result.json")
                require(!Files.exists(original, NOFOLLOW_LINKS) && !Files.exists(completed, NOFOLLOW_LINKS)) {
                    "Original systemd unit start already attempted"
                }
                phase = "${p.id}:original-start-preparation"
                val audit = installed(spec, p)
                val nextCeilingPlusMargin = Math.addExact(p.memoryMiB.toLong(), 512L)
                val reservedAuxiliary = GenerationManagedComponents.memoryReservationMiB(bundle.request)
                requirePortableHeadroom(bundle.request, Math.addExact(nextCeilingPlusMargin, reservedAuxiliary))
                bundle.request.workingBudget?.let { budget ->
                    // The envelope estimates simultaneous *working* load, not a
                    // promise that this next start cannot consume its full cgroup
                    // limit. Serialize and admit ONE next ceiling plus 512 MiB of
                    // out-of-cgroup systemd/conmon/startup overhead against the
                    // live host floor. Never sum all 132 ceilings as resident RAM.
                    require(budget.workingMiB.getValue("${spec.name}/${p.id}") <= p.memoryMiB)
                    val (available, usable) = requireFreshStartupHeadroom(bundle.request,
                        Math.addExact(nextCeilingPlusMargin, reservedAuxiliary))
                    ReleasePrivateFiles.save(generationRoot.resolve("startup-headroom-${spec.name}-${p.id}-before.json"),
                        json.encodeToString(QuadletStartupHeadroom(bundleSha256 = expected, member = spec.name,
                            process = p.id, whenObserved = "before-original-intent", memAvailableMiB = available,
                            usableDiskMiB = usable, protectedMemoryFloorMiB = bundle.request.memoryHeadroomMiB,
                            protectedDiskFloorMiB = bundle.request.diskHeadroomMiB,
                            nextCeilingPlusOwnerMarginMiB = nextCeilingPlusMargin,
                            reservedAuxiliaryMiB = reservedAuxiliary,
                            workingEnvelopeSha256 = budget.evidence.sha256)).toByteArray())
                }
                requireActivation()
                if (p.oneShot) {
                    ledger.begin(p.id)
                    ledger.prepareEnvironment(p.id)
                }
                val intent = delegated.begin(bundle.request.id, expected, spec, p, "start", pin.runtimeFingerprint)
                ReleasePrivateFiles.save(original, json.encodeToString(intent).toByteArray())
                phase = "${p.id}:systemd-startunit"
                manager.change("start", "${unit(spec,p)}.service")
                phase = "${p.id}:original-helper-cid-readback"
                // The original helper ACK and gated process result MUST both exist before
                // readiness; systemd reporting 'active' alone is insufficient.
                require(delegated.authorize(bundle.request.id, spec.name, p.id, "start", afterStartAck = true) == intent)
                val launchResult = delegated.effectPath("quadlet-launch-${spec.name}-${p.id}.result", spec.name, p.id)
                // conmon can notify systemd before the foreground JVM's next 200ms CID
                // poll. Wait for the *original* helper result, never reissue StartUnit.
                val ackDeadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(40)
                while (!Files.exists(launchResult, NOFOLLOW_LINKS)) {
                    require(System.nanoTime() < ackDeadline) { "No original foreground CID ACK after systemd readiness" }
                    delegated.authorize(bundle.request.id, spec.name, p.id, "start", afterStartAck = true)
                    Thread.sleep(200)
                }
                val launch = json.decodeFromString<QuadletLaunchResult>(ReleasePrivateFiles.read(
                    launchResult, 8192).decodeToString(throwOnInvalidSequence = true))
                val launchIntent = ReleasePrivateFiles.read(delegated.effectPath(
                    "quadlet-launch-${spec.name}-${p.id}.intent", spec.name, p.id), 8192)
                require(launch.schemaVersion == 1 && launch.nativeAcknowledged &&
                    launch.intentSha256 == ReleaseLocks.sha256(launchIntent) &&
                    launch.imageId == p.imageId && launch.containerId.matches(Regex("[a-f0-9]{64}"))) {
                    "Systemd unit is not an acknowledged original generated process"
                }
                phase = "${p.id}:native-readiness"
                val status = if (p.oneShot) {
                    ledger.nativeComplete(p.id,initializerCommands(spec), if (portableHost == null) null else launch)
                    require(ledger.completed(p.id))
                    RuntimeStatus(p.id, "completed", 0)
                } else (if (portableReady == null) ready(spec,p,launch.containerId)
                    else portableReady.invoke(spec,p,launch,pin.runtimeFingerprint)).also {
                    phase = "${p.id}:systemd-notify-mainpid-proof"
                    if (spec.fragmentBinding?.portable == null) {
                        require(portableServing == null)
                        systemdServing("${RuntimeQuadlets.unit(spec, p)}.service", launch.containerId, spec.store)
                    } else requireNotNull(portableServing)(spec,p,launch,pin.runtimeFingerprint)
                }
                require(status.id == p.id && if (p.oneShot) status.state == "completed" && status.exitCode == 0
                    else status.state == "running")
                requirePortableHeadroom(bundle.request, reservedAuxiliary)
                bundle.request.workingBudget?.let { budget ->
                    val (available, usable) = requireFreshStartupHeadroom(bundle.request, reservedAuxiliary)
                    ReleasePrivateFiles.save(generationRoot.resolve("startup-headroom-${spec.name}-${p.id}-after.json"),
                        json.encodeToString(QuadletStartupHeadroom(bundleSha256 = expected, member = spec.name,
                            process = p.id, whenObserved = "after-original-readiness", memAvailableMiB = available,
                            usableDiskMiB = usable, protectedMemoryFloorMiB = bundle.request.memoryHeadroomMiB,
                            protectedDiskFloorMiB = bundle.request.diskHeadroomMiB,
                            nextCeilingPlusOwnerMarginMiB = nextCeilingPlusMargin,
                            reservedAuxiliaryMiB = reservedAuxiliary,
                            workingEnvelopeSha256 = budget.evidence.sha256,
                            originalContainerId = launch.containerId)).toByteArray())
                }
                ReleasePrivateFiles.save(completed, json.encodeToString(QuadletMemberStart(
                    bundleSha256 = expected, member = spec.name, process = p.id,
                    installedAuditSha256 = audit, containerId = launch.containerId, status = status)).toByteArray())
                statuses += status
            }
            if (principalBaoPhase != null) {
                phase = "bao:principal-owner-readiness-${principalBaoPhase.name}"
                requirePrincipalBaoStartAcks(effects(), expected, spec.name, principalBaoPhase)
                requireNotNull(afterPrincipalBaoReadiness)(principalBaoPhase)
            }
            return statuses
        } catch (failure: Exception) {
            val interrupted = Thread.interrupted() || failure is InterruptedException
            // A failed helper's FIRST proof category belongs to its original journal
            // timestamp. This later owner-side observation is distinct and non-secret.
            val postFailureProof = runCatching {
                val selected = spec.processes.singleOrNull { phase.startsWith("${it.id}:") }
                    ?: return@runCatching null
                val leaseFile = delegated.effectPath("quadlet-delegate-${spec.name}-${selected.id}-start.intent", spec.name, selected.id)
                if (!Files.exists(leaseFile, NOFOLLOW_LINKS)) return@runCatching null
                val lease = json.decodeFromString<QuadletDelegationIntent>(
                    ReleasePrivateFiles.read(leaseFile, 8192).decodeToString())
                if (lease.bundleSha256 != expected || lease.member != spec.name ||
                    lease.ownerPid != ProcessHandle.current().pid()) return@runCatching null
                QuadletNativeLockProof.classify(lease.ownerPid, lease.ownerStartTicks,
                    generationRoot.parent.resolve("generation.lock"), memberRoot.resolve("runtime.lock"))
            }.getOrNull()
            try { ReleasePrivateFiles.save(effects().resolve("quadlet-stage-failure.observation.json"),
                json.encodeToString(QuadletStageFailureObservation(bundleSha256 = expected,
                    member = spec.name, phase = phase, failureClass = failure.javaClass.simpleName,
                    systemdObservation = (failure as? QuadletServingProofFailure)?.observation,
                    lastReadinessProbe = (failure as? QuadletReadinessTimeout)?.lastProbe,
                    postFailureOwnerProofCategory = postFailureProof)).toByteArray()) }
            catch (observation: Exception) { failure.addSuppressed(observation) }
            // Predeclare every exact stop delegation BEFORE the fence. Otherwise the
            // still-owned foreground helper interprets the fence as owner death and
            // performs an emergency stop concurrently with the intended StopUnit.
            val attempted = PrivateDeployment.validate(spec, portableHost?.context).asReversed().filter { p ->
                Files.exists(effects().resolve("quadlet-member-${spec.name}-${p.id}.intent.json"), NOFOLLOW_LINKS) &&
                    (portableHost == null || Files.exists(delegated.effectPath(
                        "quadlet-launch-${spec.name}-${p.id}.result", spec.name, p.id), NOFOLLOW_LINKS)) &&
                    !Files.exists(delegated.effectPath("quadlet-delegate-${spec.name}-${p.id}-stop.intent",spec.name,p.id), NOFOLLOW_LINKS)
            }
            // An already attempted original STOP (including the notebook bootstrap
            // retirement) is NEVER selected for a second systemctl StopUnit.
            for (p in attempted) try { delegated.begin(bundle.request.id, expected, spec, p,
                "stop", pin.runtimeFingerprint) }
            catch (stop: Exception) { failure.addSuppressed(stop) }
            try { RuntimeMaintenance.create(memberRoot, pin.runtimeFingerprint, "update", null) }
            catch (fence: Exception) { failure.addSuppressed(fence) }
            // Each systemd stop still targets its retained CID under the SAME owner
            // lock. Missing effects remain fenced and are never replayed here.
            for (p in attempted) {
                if (!Files.exists(delegated.effectPath(
                    "quadlet-delegate-${spec.name}-${p.id}-stop.intent",spec.name,p.id), NOFOLLOW_LINKS)) continue
                try { manager.change("stop", "${unit(spec,p)}.service") }
                catch (stop: Exception) { failure.addSuppressed(stop) }
            }
            if (interrupted) Thread.currentThread().interrupt()
            throw failure
        }
    }
}

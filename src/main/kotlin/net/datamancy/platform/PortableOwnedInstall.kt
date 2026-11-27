package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.json.*

/** Selected installed controller boundary. No test deck can construct this owner. All
 * privileged operations still belong to GenerationRuntime's retained locks and delegates. */
internal class PortableOwnedInstall private constructor(
    val context: PortableInstallContext,
    val host: PortableHostRuntime,
    val release: PortableReleaseInputs,
    val controllerJar: Path,
    val controllerLauncher: Path,
) {
    private val distribution by lazy { release.verifyInstalled(context) }
    companion object {
        fun open(context: PortableInstallContext, executingJar: Path): PortableOwnedInstall {
            require(!context.detachedFixture && PortableInstallContract.reopen(context.binding) == context)
            val host = PortableHostRuntime.from(context)
            val release = PortableReleaseInputs.openSelected(context)
            val launcher = Path.of(release.controllerLauncher(context).path)
            val jar = context.releaseRoot.resolve("controller/lib/p0-v3-platform.jar")
            require(executingJar == jar) { "Executing Platform is not the selected installed controller JAR" }
            return PortableOwnedInstall(context,host,release,jar,launcher)
        }
    }

    /** Compare raw bytes produced by the very same installed Acceptance source reader.
     * No BEGIN, socket, credential, product runtime, or output file is used here. */
    fun requireDefinitionAgreement() {
        val acceptance = distribution.acceptanceLauncher
        val java = Path.of(host.tool("java").path)
        val observed = PortableHostCommand(listOf(acceptance.toString(),"definition-preimage",
            distribution.acceptanceProducts.path, distribution.acceptanceManifest.path),
            mapOf("JAVA_HOME" to java.parent.parent.toString(), "PATH" to "/usr/bin:/bin",
                "LANG" to "C.UTF-8", "LC_ALL" to "C.UTF-8", "HOME" to context.dataRoot.toString()))
            .run(30,1048576)
        require(observed.exitCode == 0) { "Installed Acceptance definition reader refused the selected suite" }
        distribution.requireRecomputedDefinition(observed.output.encodeToByteArray())
    }

    /** Call under retained generation/RSS exclusion before any PREPARE write. */
    fun requireFreshSources(plan: AssemblyPlan, ownership: BoundSiteOwnership): PortableGraphMaterializers {
        host.requireOwner()
        require(plan.portableContext == context && plan.generation.portable == context.binding &&
            plan.generation.id == context.generation && plan.specs.single().name == context.member &&
            plan.generation.workingBudget == null && ownership.assembly == plan.summary &&
            ownership.approvedHosts == PortablePrivateRoutes.from(context).hosts.values.toSet()) {
            "Foreign portable owner preparation"
        }
        val request = plan.summary.request
        PortableInstallSource.validateAssembly(context,request,release.inventoryBytes)
        PortableInstallSource.validateSelectedGraph(context,request,plan.specs.single())
        require(listOf(context.generationRoot, context.memberRoot, context.memberBase.resolve("${context.member}.json"),
            FreshNativeIngressCustody.portableRecord(context), FreshNtfyCustody.portableRecord(context)).all {
            Files.notExists(it,NOFOLLOW_LINKS)
        }) { "Portable preparation already attempted or cannot prove absence" }
        OwnerRecoveryAgeIdentity.verifyLocal(context.generation,context)
        PortableManagedSource.requireProspectiveMaterialize(context,release,requireNotNull(plan.generation.managedLanes))
        require(plan.generation.forgejoCi == PortableReleaseInputProducer.readForgejoCi(context,release))
        PortableReleaseInputProducer.caddyTool(context,release)
        return PortableGraphMaterializers.open(context)
    }

    internal fun requireCohortBundle(retained: PortableHostRuntime,bundle: GenerationBundle) {
        require(retained.context.policy.siteId == context.policy.siteId && retained.context.bootstrap == context.bootstrap &&
            retained.context.binding == bundle.request.portable)
        val original = open(retained.context,controllerJar)
        val bytes = ReleasePrivateFiles.read(retained.generationRoot.resolve("bundle.json"))
        require(Json.decodeFromString<GenerationBundle>(bytes.decodeToString(throwOnInvalidSequence = true)) == bundle)
        val digest = ReleaseLocks.sha256(bytes)
        if (bundle.recoverySourceKopia == null) original.requireCompletedPreparation(bundle,digest)
        else original.requireCompletedPortableImport(bundle,digest)
    }

    /** Owner-only readback. A bundle that survived an interrupted result write is
     * not a completed preparation, even if its graph and content hashes parse. */
    fun requireCompletedPreparation(bundle: GenerationBundle,expected: String) {
        requireBoundBundle(bundle)
        host.requireOwner()
        val root = context.generationRoot
        val ownership = requireNotNull(bundle.ownership)
        val assemblyHash = requireNotNull(bundle.assemblySha256)
        val json = Json { encodeDefaults = true }
        val assembly = ReleasePrivateFiles.read(root.resolve("assembly.intent.json"))
        val originalOwnership = ReleasePrivateFiles.read(root.resolve("ownership.intent.json"))
        val result = json.decodeFromString<AssemblyPreparationOutcome>(ReleasePrivateFiles.read(root.resolve("assembly.result.json"),8192)
            .decodeToString(throwOnInvalidSequence = true))
        require(assembly.contentEquals(json.encodeToString(ownership.assembly).encodeToByteArray()) &&
            ReleaseLocks.sha256(assembly) == assemblyHash &&
            originalOwnership.contentEquals(json.encodeToString(ownership).encodeToByteArray()) &&
            result == AssemblyPreparationOutcome(assemblyHash,true,expected)) {
            "Portable bundle lacks its original complete preparation receipt"
        }
        val pin = bundle.members.single()
        val memberIntent = json.decodeFromString<AssemblyMemberIntent>(ReleasePrivateFiles.read(
            root.resolve("${context.member}.prepare.intent.json"),8192).decodeToString(throwOnInvalidSequence = true))
        val memberResult = json.decodeFromString<GenerationPin>(ReleasePrivateFiles.read(
            root.resolve("${context.member}.prepare.result.json")).decodeToString(throwOnInvalidSequence = true))
        require(memberIntent == AssemblyMemberIntent(assemblyHash,context.member,pin.manifestSha256) && memberResult == pin)
    }

    fun requireCapacity(plan: AssemblyPlan): GenerationCapacity =
        PortableCapacityAdmission.admitPrepare(host,plan,::requireCohortBundle)

    fun requireCapacity(bundle: GenerationBundle, restart: Boolean = false): GenerationCapacity =
        if (restart) PortableCapacityAdmission.admitRestart(host,bundle,::requireCohortBundle)
        else PortableCapacityAdmission.admitInstall(host,bundle,::requireCohortBundle)

    fun requireSelectedImages(spec: PrivateDeploymentSpec) {
        require(spec.fragmentBinding?.portable == context.binding && spec.name == context.member)
        PortableImageInstall.requireInstalled(host,release)
    }

    fun requirePreparedSources(bundle: GenerationBundle) {
        requireBoundBundle(bundle)
        ForgejoCiSourcePlan.requirePreparedPortable(context,release,requireNotNull(bundle.request.forgejoCi))
        PortableManagedSource.requireMaterialized(context,release,requireNotNull(bundle.request.managedLanes))
    }

    internal data class NativeServices(val ci: PortableForgejoCi, val managed: PortableManagedRuntime)

    /** Pure admission of selected custody and materialized inputs. Actual lifecycle
     * operations have their own original intents, native readback and terminal results. */
    fun nativeServices(bundle: GenerationBundle): NativeServices {
        requirePreparedSources(bundle)
        return NativeServices(PortableForgejoCi.open(host,release,bundle),PortableManagedRuntime.open(host,release,bundle))
    }
    fun requireNativeServices(bundle: GenerationBundle) { nativeServices(bundle) }

    /** Read back existing units, never re-run a copy or infer a missing install ACK. */
    fun requireOriginalInstalledUnits(bundle: GenerationBundle, expected: String) {
        host.requireOwnerLocks()
        requireBoundBundle(bundle)
        val root = context.generationRoot
        val rawBundle = ReleasePrivateFiles.read(root.resolve("bundle.json"),4194304)
        require(ReleaseLocks.sha256(rawBundle) == expected &&
            PortableInstallContract.json.decodeFromString<GenerationBundle>(rawBundle.decodeToString(throwOnInvalidSequence = true)) == bundle)
        val spec = bundle.members.single().spec
        val prefix = "quadlet-install-${spec.name}"
        val rawIntent = ReleasePrivateFiles.read(root.resolve("$prefix.intent.json"),262144)
        val intent = PortableInstallContract.json.decodeFromString<QuadletInstallIntent>(rawIntent.decodeToString(throwOnInvalidSequence = true))
        val result = PortableInstallContract.json.decodeFromString<QuadletInstallResult>(
            ReleasePrivateFiles.read(root.resolve("$prefix.result.json"),65536).decodeToString(throwOnInvalidSequence = true))
        val rendered = RuntimeQuadlets.render(spec,host)
        val files = rendered.files.mapKeys { (path, _) -> host.quadletDestination(path).toString() }
        require(intent.schemaVersion == 1 && intent.generation == context.generation && intent.member == spec.name &&
            intent.bundleSha256 == expected && intent.specSha256 == rendered.specSha256 &&
            (intent.ownerPid ?: 0L) > 1 && (intent.ownerStartTicks ?: 0L) > 0 && intent.stagedDestinations == files.keys.toList() && intent.filesSha256 == files.mapValues { (_, value) ->
                ReleaseLocks.sha256(value.encodeToByteArray())
            } && result.schemaVersion == 1 && result.intentSha256 == ReleaseLocks.sha256(rawIntent))
        val audit = RuntimeQuadletInstalledAudit(host = host)
        require(result.installedAuditSha256 == spec.processes.associate { it.id to audit.audit(spec,it) }) {
            "Current effective Quadlet units differ from original installed readback"
        }
    }

    /** Reopened by the exact systemd helper. No caller supplies a PID, root, CID or generator argv. */
    fun dispatchUnit(action: String, member: String, id: String): String {
        host.requireOwner()
        require(member == context.member)
        val root = context.generationRoot
        val generation = context.generation
        val bytes = ReleasePrivateFiles.read(root.resolve("bundle.json"),1048576)
        val bundle = Json.decodeFromString<GenerationBundle>(bytes.decodeToString(throwOnInvalidSequence = true))
        val bundleHash = ReleaseLocks.sha256(bytes)
        val recovered = bundle.recoverySourceKopia != null
        if (recovered) requireCompletedPortableImport(bundle,bundleHash)
        else requireCompletedPreparation(bundle,bundleHash)
        val verify: (GenerationBundle) -> Unit = { loaded ->
            if (recovered) requireCompletedPortableImport(loaded,bundleHash) else requireBoundBundle(loaded)
        }
        val spec = bundle.members.single().spec
        val process = spec.processes.single { it.id == id }
        val delegate = RuntimeQuadletDelegation.portable(host,verify)
        val transport = PortableOwnerCommands(host)
        val json = Json { encodeDefaults = true }
        return when (action) {
            "unit-guard-portable" -> {
                transport.guard(spec,process,delegate)
                "Portable post-exit guard returned; no original operation replayed"
            }
            "unit-stop-portable" -> json.encodeToString(RuntimeQuadletStop(root,delegate,
                transport.processCommands(spec,process,delegate)).stop(generation,member,id))
            "unit-admit-portable" -> json.encodeToString(delegate.acknowledge(generation,member,id,"start"))
            "unit-run-portable" -> {
                val lease = delegate.authorize(generation,member,id,"start",afterStartAck = true)
                require(lease.bundleSha256 == ReleaseLocks.sha256(bytes))
                val result = RuntimeQuadletUnitRun(root,delegate,
                    generated = { sealed, p -> RuntimeQuadletGeneratedStart.fromPinnedGenerator(sealed,p,host) },
                    native = transport.processCommands(spec,process,delegate),
                    launch = { argv, check ->
                        val init = ReleaseLocks.sha256(ReleasePrivateFiles.read(root.resolve("quadlet-$id.intent.json"),8192))
                        transport.runInitializer(spec,process,lease.fingerprint,init,argv,check)
                    },
                    foreground = { argv, check, acknowledge, custody, stop ->
                        transport.superviseForeground(spec,process,lease.fingerprint,argv,System.getenv("NOTIFY_SOCKET"),
                            check,acknowledge,custody,stop)
                    },runtimeRoot = context.memberBase,generationBase = context.generationBase,
                    kernelConfinement = { sealed, p, cid, pid -> RuntimeQuadletKernelConfinement.verify(sealed,p,cid,pid,host = host) },
                    ownerProof = delegate::originalOwnerProof,portable = host).run(generation,member,id)
                json.encodeToString(result)
            }
            else -> error("Unknown selected unit helper")
        }
    }

    /** Lightweight immutable receipt check for each systemd helper. The foreground RESTORE owner
     * separately authenticates the full capsule, imports and lock cohort before releasing the fence. */
    fun requireCompletedPortableImport(bundle: GenerationBundle, digest: String) {
        host.requireOwner()
        requireRecoveredGraph(bundle)
        val root = context.generationRoot
        fun raw(file: String, limit: Int = 65536) = ReleasePrivateFiles.read(root.resolve(file),limit)
        val wire = PortableOwnerEpisodes.json
        val snapshot = requireNotNull(bundle.recoverySourceKopia)
        val importIntent = wire.decodeFromString<Map<String,String>>(raw("import.intent.json").decodeToString(throwOnInvalidSequence = true))
        val result = wire.decodeFromString<GenerationOutcome>(raw("import.result.json").decodeToString(throwOnInvalidSequence = true))
        val fence = wire.decodeFromString<MaintenanceFence>(raw("quadlet-import-fence.result.json").decodeToString(throwOnInvalidSequence = true))
        val pin = bundle.members.single()
        require(ReleaseLocks.sha256(raw("bundle.json",4194304)) == digest &&
            importIntent["action"] == "quadlet-cold-import-v1" && importIntent["source"] == snapshot.generation &&
            importIntent["sourceBundleSha256"] == snapshot.bundleSha256 && importIntent["targetBundleSha256"] == digest &&
            importIntent["captureId"] == snapshot.id && importIntent["snapshotId"] == snapshot.snapshotId &&
            importIntent["verificationId"]?.matches(Regex("ver-[a-f0-9]{12}")) == true &&
            wire.decodeFromString<KopiaSnapshotReceipt>(raw("recovery.source.json").decodeToString(throwOnInvalidSequence = true)) == snapshot &&
            wire.decodeFromString<GenerationIntent>(raw("stage.intent.json").decodeToString(throwOnInvalidSequence = true)) ==
                GenerationIntent("restore-import",digest) &&
            result == GenerationOutcome("restore-import",digest,true,fences = mapOf(context.member to fence.id)) &&
            fence.reason == "restore" && fence.stageTarget == null && fence.fingerprint == pin.runtimeFingerprint)
        val volumes = wire.decodeFromString<List<QuadletColdImportVolumeResult>>(
            raw("quadlet-import-member.result.json").decodeToString(throwOnInvalidSequence = true))
        require(volumes.map { it.volume } == pin.spec.volumes.map { it.id })
        for (receipt in volumes) {
            require(receipt.schemaVersion == 1 && receipt.member == context.member && receipt.fingerprint == pin.runtimeFingerprint &&
                receipt.intentSha256 == ReleaseLocks.sha256(raw("quadlet-import-${receipt.volume}.intent.json")) &&
                receipt == wire.decodeFromString<QuadletColdImportVolumeResult>(raw("quadlet-import-${receipt.volume}.result.json")
                    .decodeToString(throwOnInvalidSequence = true)))
        }
    }

    private fun requireRecoveredGraph(bundle: GenerationBundle) {
        val original = requireNotNull(bundle.recoverySourceKopia)
        KopiaGenerationStore.validate(original)
        val request = bundle.request
        val pin = bundle.members.single()
        require(request.portable == context.binding && request.id == context.generation && original.generation != request.id &&
            request.candidateSha256 == context.candidateSha256 && request.releaseCandidateSha256 == context.candidateSha256 &&
            request.workingBudget == null && request.baoBootstrapOperation == null && request.recoveredBaoOriginal != null &&
            request.rssPlan == null && request.recoveredRssPlan?.portableInert == true && request.forgejoCi == null &&
            bundle.ownership == null && bundle.assemblySha256 == null && bundle.ownedUpdate == null && bundle.recoverySourceArchiveSha256 == null &&
            pin.member.name == context.member && pin.spec.processes.none { it.oneShot } &&
            pin.inputHashes.keys == PrivateDeployment.inputNames(pin.spec).toSet() &&
            pin.inputHashes.values.all(PortableInstallContract.digest::matches) &&
            pin.runtimeFingerprint == PrivateDeployment.expectedFingerprint(pin.spec,pin.inputHashes,context))
        val compiled = CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(release.inventory,context.member,FragmentPhase.RESTORE,
            controllerSha256 = release.controllerSha256,controllerUid = context.bootstrap.ownerUid.toInt(),
            controllerGid = context.bootstrap.ownerGid.toInt(),portable = context)
        require(pin.spec == compiled && GenerationRuntime.validateScope(request,context) == listOf(pin.member)) {
            "Foreign selected RESTORE graph"
        }
    }

    /** Used on both owner and selected root-copy verification; don't trust a matching
     * generation name alone. The root caller need not read secret member inputs here. */
    fun requireBoundBundle(bundle: GenerationBundle) {
        if (bundle.recoverySourceKopia != null) {
            requireRecoveredGraph(bundle)
            return
        }
        require(bundle.request.portable == context.binding && bundle.request.id == context.generation &&
            bundle.request.candidateSha256 == context.candidateSha256 &&
            bundle.request.releaseCandidateSha256 == context.candidateSha256 && bundle.request.workingBudget == null &&
            bundle.recoverySourceKopia == null && bundle.recoverySourceArchiveSha256 == null && bundle.ownedUpdate == null)
        val owner = requireNotNull(bundle.ownership)
        val spec = bundle.members.single().spec
        val request = owner.assembly.request
        require(owner.approvedHosts == PortablePrivateRoutes.from(context).hosts.values.toSet())
        PortableInstallSource.validateSelectedGraph(context,request,spec,release)
        require(spec == CanonicalSharedYamlGraph.pendingPrincipalBaoSpec(release.inventory,context.member,
            controllerSha256 = release.controllerSha256,controllerUid = context.bootstrap.ownerUid.toInt(),
            controllerGid = context.bootstrap.ownerGid.toInt(),portable = context)) { "Sealed portable graph changed" }
        SiteOwnerships.checkSealed(bundle,context)
    }
}

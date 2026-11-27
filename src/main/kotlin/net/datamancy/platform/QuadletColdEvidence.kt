package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json

/** Authenticated ORIGINAL Quadlet initializer and stop evidence, not a synthetic
 * PrivateDeployment.runtime.jobs file and not a startup/qualification grant.
 */
@Serializable internal data class QuadletColdSourceEvidence(val member: String,
    val terminalSha256: String, val originalFiles: List<String>,
    @OptIn(ExperimentalSerializationApi::class) @EncodeDefault(EncodeDefault.Mode.NEVER)
    val portableEpisode: String? = null)

internal object QuadletColdEvidence {
    private val hash = Regex("[a-f0-9]{64}")
    private val file = Regex("[a-z0-9.-]{1,192}\\.json")
    private val json = Json { ignoreUnknownKeys = false }
    fun terminal(member: String) = "$member/quadlet/terminal.json"
    fun original(member: String, name: String) = "$member/quadlet/original/$name"
    fun ledgerHash(spec: PrivateDeploymentSpec, receipt: QuadletCapacityTerminalObservation): String {
        require(receipt.member == spec.name && spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2)
        val initializers = spec.processes.filter { it.oneShot }
        require(initializers.isNotEmpty())
        val text = "quadlet-original-initializers-v1\n" + initializers.joinToString("\n") { process ->
            "${process.id}:${receipt.originalEvidenceSha256.getValue("quadlet-member-${spec.name}-${process.id}.result.json")}"
        } + "\n"
        return ReleaseLocks.sha256(text.toByteArray())
    }
    internal data class PortableCapture(val evidence: QuadletColdSourceEvidence, val payloads: Map<String, Path>)
    private const val CA = "caddy-internal-ca.pem"
    private const val CA_ACK = "caddy-internal-ca.readback.json"
    private const val BAO_PROOF = "bao-original-infrastructure.result.json"
    private const val BAO_ISSUER = "bao-original-issuer.result.json"
    private const val BAO_EXPORT = "bao-original-init-export.result.json"
    private const val BAO_EXPORT_INTENT = "bao-original-init-export.intent.json"
    private const val BAO_ENVELOPE = "bao-original-init.age"
    private val baoEvidence = setOf(BAO_PROOF,BAO_ISSUER,BAO_EXPORT,BAO_EXPORT_INTENT,BAO_ENVELOPE)
    private const val READY = "owner-ready.json"
    private const val STAGE = "owner-stage.result.json"
    private fun start(id: String) = "start-$id.result.json"
    private fun stop(id: String) = "stop-$id.result.json"
    private fun stopIntent(id: String) = "stop-$id.intent.json"
    private val episodeId = Regex("e-[a-f0-9]{12}")

    private fun requirePortableTerminal(terminal: PortableOwnerTerminal, binding: PortableRunBinding,
        spec: PrivateDeploymentSpec, expected: String) {
        val ids = spec.processes.map { it.id }.toSet()
        require(terminal.schemaVersion == 1 && terminal.episode.schemaVersion == 1 &&
            terminal.episode.binding == binding && terminal.episode.bundleSha256 == expected &&
            episodeId.matches(terminal.episode.episodeId) && terminal.episode.ordinal in 1..64 &&
            terminal.stoppedCids.keys == ids && terminal.terminalEvidence.keys == ids &&
            terminal.stoppedCids.values.toSet().size == ids.size && terminal.stoppedCids.values.all(hash::matches) &&
            terminal.terminalEvidence.values.all(hash::matches) && hash.matches(terminal.readySha256) &&
            java.util.UUID.fromString(terminal.fenceId).toString() == terminal.fenceId)
    }

    private fun readReady(file: Path, terminal: PortableOwnerTerminal): PortableOwnerReady {
        val bytes = ReleasePrivateFiles.read(file,65536)
        require(ReleaseLocks.sha256(bytes) == terminal.readySha256)
        return json.decodeFromString<PortableOwnerReady>(bytes.decodeToString(throwOnInvalidSequence = true)).also {
            require(it.schemaVersion == 1 && it.episode == terminal.episode && hash.matches(it.stageSha256))
        }
    }

    private fun portableLedger(spec: PrivateDeploymentSpec, ready: PortableOwnerReady): String {
        require(ready.acknowledgements.keys == spec.processes.map { it.id }.toSet() && ready.acknowledgements.values.all(hash::matches))
        val lines = spec.processes.filter { it.oneShot }.joinToString("\n") { "${it.id}:${ready.acknowledgements.getValue(it.id)}" }
        return ReleaseLocks.sha256("portable-original-initializers-v1\n$lines\n".encodeToByteArray())
    }

    private fun entry(root: Path, bundle: GenerationBundle, expected: String,
        terminal: PortableOwnerTerminal): PortableOwnerEpisodes.Entry {
        val spec = bundle.members.single().spec
        requirePortableTerminal(terminal,requireNotNull(bundle.request.portable),spec,expected)
        return PortableOwnerEpisodes.current(root).also {
            require(it.episode == terminal.episode &&
                PortableOwnerEpisodes.read<PortableOwnerTerminal>(it.directory.resolve("terminal.json"),65536) == terminal)
        }
    }

    fun portableLedgerHash(root: Path, bundle: GenerationBundle, expected: String, terminal: PortableOwnerTerminal): String =
        portableLedger(bundle.members.single().spec,readReady(entry(root,bundle,expected,terminal).directory.resolve("ready.json"),terminal))

    /** Archive original journals without redefining them as historical capacity/STOP receipts. */
    fun portableCapture(context: PortableInstallContext, bundle: GenerationBundle, expected: String,
        terminal: PortableOwnerTerminal): PortableCapture {
        PortablePrivateRoutes.requireContext(bundle,context)
        val host = PortableHostRuntime.from(context)
        host.requireOwnerLocks()
        val root = host.generationRoot
        val pin = bundle.members.single()
        val spec = pin.spec
        require(bundle.recoverySourceKopia == null) { "Capture requires the original INSTALL member" }
        val entry = entry(root,bundle,expected,terminal)
        val readyPath = entry.directory.resolve("ready.json")
        val ready = readReady(readyPath,terminal)
        portableLedger(spec,ready)
        val effects = entry.effects(root)
        val native = GenerationFreshBaoStage.verifyNative(bundle,expected,verifyPrivateInputs=false,portable=context)
        GenerationFreshBaoStage.verifyInfrastructureExport(bundle,native,context)
        val custody = root.resolve("bao-custody")
        val generation = context.generation
        val original = sortedMapOf(READY to readyPath, STAGE to effects.resolve("stage.result.json"),
            CA to root.resolve("ingress/trust/$CA"), CA_ACK to root.resolve("ingress/trust/$CA_ACK"),
            BAO_PROOF to GenerationBaoInfrastructure.proofPath(root,generation),
            BAO_ISSUER to custody.resolve("$generation-original-issuer.result.json"),
            BAO_EXPORT to custody.resolve("$generation-original-init-export.result.json"),
            BAO_EXPORT_INTENT to custody.resolve("$generation-original-init-export.intent.json"),
            BAO_ENVELOPE to custody.resolve("$generation-original-init.age"))
        require(ReleaseLocks.sha256(ReleasePrivateFiles.read(original.getValue(STAGE),65536)) == ready.stageSha256)
        val notebook = if (NotebookSelectedGraph.selected(root,spec)) setOf("alice","bob") else emptySet()
        for (process in spec.processes) {
            val id = process.id
            val p = if (process.oneShot || id in notebook) root else effects
            val started = p.resolve("quadlet-member-${spec.name}-$id.result.json")
            require(ReleaseLocks.sha256(ReleasePrivateFiles.read(started,8192)) == ready.acknowledgements.getValue(id))
            original[start(id)] = started
            val stopped = if (id !in notebook) p.resolve("quadlet-stop-${spec.name}-$id.result.json")
            else Files.list(root.resolve("notebooks/retire/$id")).use { files ->
                val candidates = files.filter { it.fileName.toString().matches(Regex("[0-9]{4}\\.retire\\.result\\.json")) }
                    .limit(257).toList()
                require(candidates.size <= 256)
                candidates.single { ReleaseLocks.sha256(ReleasePrivateFiles.read(it,8192)) == terminal.terminalEvidence.getValue(id) }
            }
            require(ReleaseLocks.sha256(ReleasePrivateFiles.read(stopped,8192)) == terminal.terminalEvidence.getValue(id))
            original[stop(id)] = stopped
            original[stopIntent(id)] = stopped.resolveSibling(stopped.fileName.toString().removeSuffix("result.json") + "intent.json")
        }
        val terminalFile = entry.directory.resolve("terminal.json")
        val evidence = QuadletColdSourceEvidence(spec.name,ReleaseLocks.sha256(ReleasePrivateFiles.read(terminalFile,65536)),
            original.keys.toList(),terminal.episode.episodeId)
        return PortableCapture(evidence,original.mapKeys { (name,_) -> QuadletColdEvidence.original(spec.name,name) } +
            (QuadletColdEvidence.terminal(spec.name) to terminalFile))
    }

    fun originalCaddyCa(checked: RecoveredGeneration): ActivationInput {
        val source = checked.manifest.quadletSources.single()
        require(source.portableEpisode != null && checked.check.kopiaSnapshotId != null)
        val name = original(source.member,CA)
        val file = checked.manifest.files.single { it.name == name }
        val path = checked.root.resolve(name)
        require(ReleaseLocks.sha256(ReleasePrivateFiles.read(path,65536)) == file.sha256)
        return ActivationInput(path.toString(),file.sha256)
    }

    private fun requirePinnedFile(manifest: CapsuleManifest, member: String, name: String, path: Path, max: Int = 65536) {
        val payload = manifest.files.single { it.name == original(member,name) }
        val bytes = ReleasePrivateFiles.read(path,max)
        require(bytes.size.toLong() == payload.bytes && ReleaseLocks.sha256(bytes) == payload.sha256) {
            "Original custody diverges from the authenticated capture"
        }
    }

    fun requireOriginalBao(manifest: CapsuleManifest, context: PortableInstallContext, expectedBundle: String) {
        require(manifest.generation == context.generation && manifest.bundleSha256 == expectedBundle &&
            manifest.quadletSources.single().let { it.member == context.member && it.portableEpisode != null })
        val root = context.generationRoot
        val custody = root.resolve("bao-custody")
        val id = context.generation
        requirePinnedFile(manifest,context.member,BAO_PROOF,GenerationBaoInfrastructure.proofPath(root,id))
        requirePinnedFile(manifest,context.member,BAO_ISSUER,custody.resolve("$id-original-issuer.result.json"))
        requirePinnedFile(manifest,context.member,BAO_EXPORT,custody.resolve("$id-original-init-export.result.json"))
        requirePinnedFile(manifest,context.member,BAO_EXPORT_INTENT,custody.resolve("$id-original-init-export.intent.json"))
        requirePinnedFile(manifest,context.member,BAO_ENVELOPE,custody.resolve("$id-original-init.age"),131072)
    }

    /** Later target CASE/owner reads need only the original immutable capture manifest and
     * exact local extraction already authenticated by the import receipt, not another restore. */
    fun originalCaddyCaForTarget(context: PortableInstallContext, bundle: GenerationBundle, expected: String): ActivationInput {
        PortablePrivateRoutes.requireContext(bundle,context)
        val snapshot = requireNotNull(bundle.recoverySourceKopia).also(KopiaGenerationStore::validate)
        val source = PortablePrivateRoutes.originalContext(context,snapshot.generation)
        val root = context.generationRoot
        require(ReleaseLocks.sha256(ReleasePrivateFiles.read(root.resolve("bundle.json"),4194304)) == expected)
        val observed = json.decodeFromString<KopiaSnapshotReceipt>(ReleasePrivateFiles.read(root.resolve("recovery.source.json"),8192)
            .decodeToString(throwOnInvalidSequence = true))
        val imported = json.decodeFromString<GenerationOutcome>(ReleasePrivateFiles.read(root.resolve("import.result.json"),65536)
            .decodeToString(throwOnInvalidSequence = true))
        val intent = json.decodeFromString<Map<String,String>>(ReleasePrivateFiles.read(root.resolve("import.intent.json"),8192)
            .decodeToString(throwOnInvalidSequence = true))
        val verification = intent.getValue("verificationId")
        require(observed == snapshot && imported.action == "restore-import" && imported.passed && imported.failureType == null &&
            imported.bundleSha256 == expected && imported.fences.keys == setOf(context.member) &&
            intent["action"] == "quadlet-cold-import-v1" && intent["targetBundleSha256"] == expected &&
            intent["source"] == source.generation && intent["sourceBundleSha256"] == snapshot.bundleSha256 &&
            intent["captureId"] == snapshot.id && intent["snapshotId"] == snapshot.snapshotId &&
            verification.matches(Regex("ver-[a-f0-9]{12}")))
        val extraction = source.generationRoot.resolve("kopia-verifications/$verification/recovered")
        val raw = ReleasePrivateFiles.read(extraction.resolve("manifest.json"),4194304)
        require(ReleaseLocks.sha256(raw) == snapshot.manifestSha256)
        val manifest = json.decodeFromString<CapsuleManifest>(raw.decodeToString(throwOnInvalidSequence = true))
        require(manifest.bundleSha256 == snapshot.bundleSha256 && manifest.generation == source.generation &&
            manifest.id == snapshot.id && manifest.quadletSources.single().let { it.member == source.member && it.portableEpisode != null })
        val relative = original(source.member,CA)
        val path = extraction.resolve(relative)
        requirePinnedFile(manifest,source.member,CA,path)
        return ActivationInput(path.toString(),manifest.files.single { it.name == relative }.sha256)
    }

    fun validate(manifest: CapsuleManifest) {
        val sources = manifest.quadletSources
        require(sources.size <= manifest.members.size && sources.map { it.member }.distinct().size == sources.size)
        val expected = mutableSetOf<String>()
        for (source in sources) {
            require(source.member.startsWith(manifest.generation + "-") && source.member in manifest.members.map { it.name } &&
                hash.matches(source.terminalSha256) && source.originalFiles.size in 1..(if (source.portableEpisode == null) 128 else 768) &&
                source.originalFiles.distinct().size == source.originalFiles.size &&
                source.originalFiles.all { (it.matches(file) || source.portableEpisode != null && it in setOf(CA,BAO_ENVELOPE)) && !it.startsWith("runtime.") } &&
                (source.portableEpisode == null || episodeId.matches(source.portableEpisode))) {
                "Invalid Quadlet original evidence partition"
            }
            expected += terminal(source.member)
            expected += source.originalFiles.map { original(source.member, it) }
        }
        val actual = manifest.files.map { it.name }.filter { "/quadlet/" in it }.toSet()
        require(actual == expected && manifest.files.filter { it.name in expected }.all {
            it.bytes in 1..(if (it.name.endsWith("/$BAO_ENVELOPE")) 131072L else 65536L) && hash.matches(it.sha256)
        }) { "Unknown or incomplete Quadlet original-evidence payload" }
    }
    private fun verifyPortable(source: QuadletColdSourceEvidence, pin: GenerationPin,
        frozen: FrozenRuntimeObservation, manifest: CapsuleManifest, raw: ByteArray,
        bytes: (String) -> ByteArray): Set<String> {
        val binding = requireNotNull(pin.spec.fragmentBinding?.portable)
        val terminal = json.decodeFromString<PortableOwnerTerminal>(raw.decodeToString(throwOnInvalidSequence = true))
        val spec = pin.spec
        requirePortableTerminal(terminal,binding,spec,manifest.bundleSha256)
        require(binding.generation == manifest.generation && terminal.episode.episodeId == source.portableEpisode &&
            terminal.fenceId == frozen.fenceId)
        val names = setOf(READY,STAGE,CA,CA_ACK) + baoEvidence + spec.processes.flatMap { listOf(start(it.id),stop(it.id),stopIntent(it.id)) }
        require(source.originalFiles.toSet() == names)
        fun originalBytes(name: String) = bytes(original(spec.name,name))
        val readyRaw = originalBytes(READY)
        require(ReleaseLocks.sha256(readyRaw) == terminal.readySha256)
        val ready = json.decodeFromString<PortableOwnerReady>(readyRaw.decodeToString(throwOnInvalidSequence = true))
        require(ready.schemaVersion == 1 && ready.episode == terminal.episode && frozen.jobsSha256 == portableLedger(spec,ready) &&
            ReleaseLocks.sha256(originalBytes(STAGE)) == ready.stageSha256)
        val stage = json.decodeFromString<GenerationOutcome>(originalBytes(STAGE).decodeToString(throwOnInvalidSequence = true))
        require(stage.action == "stage" && stage.passed && stage.bundleSha256 == manifest.bundleSha256 && stage.failureType == null)
        for (p in spec.processes) {
            val id = p.id
            val status = frozen.statuses.single { it.id == id }
            val startRaw = originalBytes(start(id))
            val stopRaw = originalBytes(stop(id))
            val intentSha = ReleaseLocks.sha256(originalBytes(stopIntent(id)))
            val cid = terminal.stoppedCids.getValue(id)
            require(ReleaseLocks.sha256(startRaw) == ready.acknowledgements.getValue(id) &&
                ReleaseLocks.sha256(stopRaw) == terminal.terminalEvidence.getValue(id))
            val started = json.decodeFromString<QuadletMemberStart>(startRaw.decodeToString(throwOnInvalidSequence = true))
            require(started.schemaVersion == 1 && started.bundleSha256 == manifest.bundleSha256 && started.member == spec.name &&
                started.process == id && started.status == if (p.oneShot) RuntimeStatus(id,"completed",0) else RuntimeStatus(id,"running",null))
            if (status.state == "retired") {
                val retired = json.decodeFromString<NotebookCidRetireResult>(stopRaw.decodeToString(throwOnInvalidSequence = true))
                require(!p.oneShot && id in setOf("alice","bob") && status.exitCode == null &&
                    retired.cid == cid && retired.nativeRemoveAcknowledged && retired.intentSha256 == intentSha &&
                    hash.matches(retired.nameAbsentReadbackSha256))
            } else {
                val stopped = json.decodeFromString<QuadletStopResult>(stopRaw.decodeToString(throwOnInvalidSequence = true))
                require(stopped.schemaVersion == 1 && stopped.stopped && stopped.containerId == cid &&
                    started.containerId == cid && stopped.intentSha256 == intentSha)
            }
        }
        val ca = json.decodeFromString<CaddyIngressCaReadback>(originalBytes(CA_ACK).decodeToString(throwOnInvalidSequence = true))
        require(ca.generation == binding.generation && ca.bundleSha256 == manifest.bundleSha256 && ca.member == spec.name &&
            ca.fingerprint == pin.runtimeFingerprint && ca.currentNativeCa && ca.caSha256 == ReleaseLocks.sha256(originalBytes(CA)))
        val originalProof = json.decodeFromString<BaoInfraProof>(originalBytes(BAO_PROOF).decodeToString(throwOnInvalidSequence = true))
        val originalIssuer = json.decodeFromString<GenerationFreshBaoNativeResult>(originalBytes(BAO_ISSUER).decodeToString(throwOnInvalidSequence = true))
        val export = json.decodeFromString<BaoEncryptedExportResult>(originalBytes(BAO_EXPORT).decodeToString(throwOnInvalidSequence = true))
        val intent = json.decodeFromString<BaoEncryptedExportIntent>(originalBytes(BAO_EXPORT_INTENT).decodeToString(throwOnInvalidSequence = true))
        require(originalProof.phase == "INSTALL" && originalProof.target.generation == binding.generation &&
            originalProof.target.bundleSha256 == manifest.bundleSha256 && originalProof.target.member == spec.name &&
            originalIssuer.generation == binding.generation && originalIssuer.bundleSha256 == manifest.bundleSha256 &&
            originalIssuer.originalInit.sha256 == originalProof.originalInitSha256 &&
            export.intentSha256 == ReleaseLocks.sha256(originalBytes(BAO_EXPORT_INTENT)) &&
            intent.originalInitSha256 == originalIssuer.originalInit.sha256 &&
            intent.originalIssuerResultSha256 == ReleaseLocks.sha256(originalBytes(BAO_ISSUER)) &&
            export.originalInitSha256 == intent.originalInitSha256 && export.originalIssuerResultSha256 == intent.originalIssuerResultSha256 &&
            export.encryptedArchive.sha256 == ReleaseLocks.sha256(originalBytes(BAO_ENVELOPE)) &&
            !export.operatorOfflineHandoffAcknowledged && !export.qualificationEvidence)
        return names.map { original(spec.name,it) }.toSet() + terminal(spec.name)
    }

    fun verifyRecovered(source: QuadletColdSourceEvidence, pin: GenerationPin,
        frozen: FrozenRuntimeObservation, manifest: CapsuleManifest, bytes: (String) -> ByteArray): Set<String> {
        require(pin.spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2 && pin.spec.name == source.member &&
            manifest.generation == pin.member.name.take(14) &&
            manifest.quadletSources.singleOrNull { it.member == pin.spec.name } == source)
        val terminalPath = terminal(source.member)
        val original = bytes(terminalPath)
        require(ReleaseLocks.sha256(original) == source.terminalSha256)
        if (source.portableEpisode != null) return verifyPortable(source,pin,frozen,manifest,original,bytes)
        require(pin.spec.fragmentBinding?.portable == null) { "Portable source cannot use historical terminal evidence" }
        val receipt = json.decodeFromString<QuadletCapacityTerminalObservation>(original.decodeToString(throwOnInvalidSequence = true))
        require(receipt.schemaVersion == 1 && receipt.generation == manifest.generation &&
            receipt.bundleSha256 == manifest.bundleSha256 && receipt.member == pin.spec.name &&
            receipt.fingerprint == pin.runtimeFingerprint && receipt.fenceId == frozen.fenceId &&
            !receipt.publicActivation && !receipt.originalIsolationAcknowledged &&
            receipt.originalEvidenceSha256.keys == source.originalFiles.toSet() &&
            receipt.stoppedCids.keys == pin.spec.processes.map { it.id }.toSet() &&
            frozen.jobsSha256 == ledgerHash(pin.spec, receipt) &&
            frozen.completedInitializers == pin.spec.processes.filter { it.oneShot }.map { it.id }.toSet()) {
            "Recovered Quadlet original initializer or terminal proof changed"
        }
        for ((name, expected) in receipt.originalEvidenceSha256) {
            require(hash.matches(expected) && ReleaseLocks.sha256(bytes(original(source.member, name))) == expected) {
                "Recovered Quadlet original evidence changed"
            }
        }
        return source.originalFiles.map { original(source.member, it) }.toSet() + terminalPath
    }
}

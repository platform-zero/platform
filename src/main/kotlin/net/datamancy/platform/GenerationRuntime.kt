package net.datamancy.platform

import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import com.sun.security.auth.module.UnixSystem
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** Legacy request type name: the selected OCI distribution parent is Debian trixie;
 * a separately authenticated full JDK21 archive supplies the installed Java runtime. */
@Serializable internal data class QualificationClientJdkParentRequest(val schemaVersion:Int=1,
    val id:String,val acquisitionId:String,val selectionSha256:String)
@Serializable internal data class QualificationClientJdkParentResult(val schemaVersion:Int=1,
    val id:String,val acquisitionId:String,val imageId:String,val selectedManifestDigest:String,
    val inventory:ActivationInput,val inspect:ActivationInput)
@Serializable internal data class QualificationClientFinalInventoryResult(val schemaVersion:Int=1,
    val buildId:String,val acquisitionResult:ActivationInput,val buildResult:ActivationInput,
    val inventory:ActivationInput)

@Serializable internal data class GenerationMember(val name: String, val dependencies: List<String> = emptyList())
@Serializable internal data class GenerationRequest(val schemaVersion: Int = 1, val id: String,
    val candidateSha256: String, val members: List<GenerationMember>, val diskReservationMiB: Long,
    val memoryHeadroomMiB: Long = 16384, val diskHeadroomMiB: Long = 10240,
    val purpose: String = "private-component-integration",
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val store: RuntimeStore = RuntimeStore.LEGACY,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val releaseCandidateSha256: String? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val rssPlan: GenerationRssPlan? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val managedLanes: ManagedLanePlan? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val forgejoCi: ForgejoCiSourcePlan? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val baoBootstrapOperation: GenerationFreshBaoOperation? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val recoveredBaoOriginal: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val recoveredForgejoCi: ForgejoCiSourcePlan? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val ciRecoveryGrant: ForgejoCiRecoveryGrant? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val recoveredForgejoCiTarget: ForgejoCiSourcePlan? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val recoveredRssPlan: GenerationRssPlan? = null,
    /** Original payload budget, distinct from retained import/readback scratch. Never compounds on recovery. */
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val recoveryStateReservationMiB: Long? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val gatewayDenialProducer: OriginalGatewayDenialProducer? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val predecessorDisposition: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val memberPredecessorDisposition: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val abandonedPreparation: AbandonedPreparationLineage? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val preparedNoStartPredecessor: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val failedPreUnitStagePredecessor: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val uncertainNativeImportPredecessor: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val isolatedRootlessProbePredecessor: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val qc3PreparedNoStartPredecessor: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val q273UncertainImportPredecessor: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val q583PreparedNoStartPredecessor: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val isolatedFullWorklanePreparePredecessor: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val q9bColdPreparedUninstalledPredecessor: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val q07PartialInstalledPredecessor: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val q74ImportedInstalledPredecessor: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val q07CurrentAfterQ74: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val freshPlankaActorGrant: ActivationInput? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val workingBudget: GenerationWorkingBudget? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val portable: PortableRunBinding? = null)
@Serializable internal data class GenerationPin(val member: GenerationMember, val manifestSha256: String,
    val inputHashes: Map<String, String>, val runtimeFingerprint: String, val spec: PrivateDeploymentSpec)
@Serializable internal data class GenerationBundle(val request: GenerationRequest, val members: List<GenerationPin>,
    val memoryReservationMiB: Long, val assemblySha256: String? = null, val recoverySourceArchiveSha256: String? = null,
    val ownership: BoundSiteOwnership? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val recoverySourceKopia: KopiaSnapshotReceipt? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val ownedUpdate: OwnedUpdateLineage? = null)
@Serializable internal data class GenerationIntent(val action: String, val bundleSha256: String,
    val priorIntentSha256: String? = null)
@Serializable internal data class GenerationOutcome(val action: String, val bundleSha256: String,
    val passed: Boolean, val failureType: String? = null, val fences: Map<String, String> = emptyMap(),
    val priorIntentSha256: String? = null)
@Serializable internal data class GenerationCapacity(val availableMemoryMiB: Long, val usableDiskMiB: Long,
    val availableRuntimeLocks: Long = Long.MAX_VALUE)
@Serializable internal data class GenerationInspection(val id: String, val bundleSha256: String,
    val memoryReservationMiB: Long, val members: List<RuntimeAudit>, val publicActivation: Boolean = false,
    val fullStackQualification: Boolean = false)

internal object GenerationColdCaptureAdmission {
    fun requireSupported(bundle: GenerationBundle) {
        require(bundle.members.isNotEmpty() && bundle.members.all {
            it.spec.executionBackend == RuntimeExecutionBackend.DIRECT_PODMAN_V1
        }) { "Quadlet cold capture backend unavailable; no Kopia pending operation created" }
    }
}

internal interface GenerationBackend {
    fun audit(spec: PrivateDeploymentSpec, pristine: Boolean): RuntimeAudit
    fun apply(spec: PrivateDeploymentSpec): List<RuntimeStatus>
    fun isolate(spec: PrivateDeploymentSpec): String
}

/**
 * Live private-generation lifecycle, NOT the complete release transaction backend.
 * It never deletes volumes, releases historical isolation fences, enables boot units or publishes routes/outbound jobs.
 * Routine backup can release only its own freshly acquired temporary fences under an operation lease.
 */
internal class GenerationRuntime(private val base: Path, private val runtimeBase: Path,
    private val backend: (Map<String, String>) -> GenerationBackend,
    private val capacity: (RuntimeStore) -> GenerationCapacity,
    private val rssSchedule: (Path) -> RssSchedule = { RssSchedule.real(it) },
    private val retiredCensus: RuntimeCapacityCensus = RuntimeCapacityCensus(),
    private val portableInstall: PortableOwnedInstall? = null) {
    companion object {
        val BASE: Path = Path.of("/mnt/media/p0-v3/release-generations")
        private val json = Json { ignoreUnknownKeys = false; encodeDefaults = true }
        private val id = Regex("q-[a-f0-9]{12}")
        private val hash = Regex("[a-f0-9]{64}")
        private val privateDir = PosixFilePermissions.fromString("rwx------")
        private val privateFile = PosixFilePermissions.fromString("rw-------")

        internal fun quadletPrincipalBaoPhase(bundle: GenerationBundle, pin: GenerationPin): FragmentPhase? {
            val binding = pin.spec.fragmentBinding
            val fresh = bundle.request.baoBootstrapOperation
            if (binding?.recipe != NativeBaoPrincipalCandidate.RECIPE) {
                require(fresh?.principalInfrastructure != true) { "Typed principal setup requires the exact V2 recipe" }
                return null
            }
            require(bundle.members.single() == pin && binding.controllerSha256?.matches(hash) == true &&
                binding.controllerUid != null && binding.controllerGid != null)
            GenerationBaoInfrastructure.requireMember(pin, binding.phase, NativeBaoPrincipalCandidate.RECIPE)
            return when (binding.phase) {
                FragmentPhase.INSTALL.name -> {
                    require(fresh?.principalInfrastructure == true && bundle.ownership != null &&
                        bundle.recoverySourceKopia == null && bundle.request.recoveredBaoOriginal == null)
                    FragmentPhase.INSTALL
                }
                FragmentPhase.RESTORE.name -> {
                    require(fresh == null && bundle.ownership == null &&
                        bundle.recoverySourceKopia != null && bundle.request.recoveredBaoOriginal != null)
                    FragmentPhase.RESTORE
                }
                else -> error("Unknown principal Bao phase")
            }
        }

        internal fun quadletKopiaImportCohort(source: GenerationBundle): ColdRestoreCohort =
            when (quadletPrincipalBaoPhase(source, source.members.single())) {
                FragmentPhase.INSTALL -> ColdRestoreCohort.WHOLE_RELEASE
                FragmentPhase.RESTORE -> error("A principal Bao RESTORE is not an original capture source")
                null -> ColdRestoreCohort.FORGEJO_POSTGRES
            }

        internal fun projectQuadletKopiaImport(inventory: AcquiredInventory, checked: RecoveredGeneration,
            snapshot: KopiaSnapshotReceipt, target: String, controllerHash: String): GenerationBundle {
            val source = checked.bundle
            val snapshotHash = KopiaGenerationStore.receiptHash(snapshot)
            require(checked.check.generation == source.request.id && checked.check.generation == snapshot.generation &&
                checked.check.bundleSha256 == snapshot.bundleSha256 && checked.check.kopiaReceiptSha256 == snapshotHash &&
                checked.check.kopiaSnapshotId == snapshot.snapshotId && !checked.check.runtimeImported &&
                !checked.check.functionalRestoreVerified)
            val cohort = quadletKopiaImportCohort(source)
            if (cohort == ColdRestoreCohort.WHOLE_RELEASE && source.request.rssPlan != null) {
                RssControllerPayloads.validate(checked.manifest)
                require("controller/rss/state/rss-state.json" in checked.manifest.controllerFiles) {
                    "Private Quadlet import lacks authenticated original RSS controller state"
                }
            }
            val managed = source.request.managedLanes?.takeIf { cohort == ColdRestoreCohort.WHOLE_RELEASE }
            val manifest = managed?.let {
                val relative = "managed/source-manifest.toml"
                val sealed = checked.manifest.files.single { file -> file.name == relative }
                require(relative in checked.manifest.managedFiles)
                ReleasePrivateFiles.read(checked.root.resolve(relative), 1048576).also { bytes ->
                    require(bytes.size.toLong() == sealed.bytes && ReleaseLocks.sha256(bytes) == sealed.sha256)
                }
            }
            return FoundationRestore.bundle(source, inventory, target, snapshotHash, cohort, RuntimeStore.CANONICAL_V2,
                managedSourceManifest = manifest, targetManagedImage = managed?.let { requireNotNull(it.native.imageArchive) },
                targetControllerSha256 = controllerHash).copy(recoverySourceArchiveSha256 = null, recoverySourceKopia = snapshot)
        }
        /** Identity only; actual admission also requires the owner instance's
         * already-held RSS/generation locks and exact existing native cohort. */
        internal data class MatrixLeaseContext(val kind:String,val generationId:String,
            val bundleSha256:String,val sourceGenerationId:String?,val members:Set<String>) {
            fun permitsIssuer(generation:String,bundle:String,phase:String,source:String?):Boolean =
                generation==generationId && bundle==bundleSha256 && when(kind) {
                    "INSTALL" -> phase=="INSTALL" && source==null && sourceGenerationId==null && members.isNotEmpty()
                    "RESTORE" -> phase=="RESTORE" && source!=null && source==sourceGenerationId &&
                        source!=generation && members.isNotEmpty()
                    else -> false
                }
            fun permitsCapture(generation:String,bundle:String):Boolean = kind=="CAPTURE" &&
                generation==generationId && bundle==bundleSha256 && sourceGenerationId==null && members.isEmpty()
        }
        private data class ActiveMatrixLease(val runtime:GenerationRuntime,val context:MatrixLeaseContext)
        private val matrixLease=ThreadLocal<ActiveMatrixLease?>()
        private val candidateFields=listOf("implementationSha256","artifactsSha256",
            "configurationSha256","acceptanceSha256","sitePolicySha256",
            "qualificationScope","temporaryCredentialPolicy",
            "independentOffsiteCustodyVerified","offsiteCustodyStatus")
        /** Exact acceptance CandidateIdentity encodeDefaults=true field order and
         * local-only policy. No controller distribution may impersonate this hash. */
        internal fun canonicalLocalCandidate(value:kotlinx.serialization.json.JsonObject):ByteArray {
            require(value.keys==candidateFields.toSet() && candidateFields.take(5).all { field ->
                value.getValue(field).jsonPrimitive.isString && hash.matches(value.getValue(field).jsonPrimitive.content)
            } && value.getValue("qualificationScope")==kotlinx.serialization.json.JsonPrimitive(
                "LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE") &&
                value.getValue("temporaryCredentialPolicy")==kotlinx.serialization.json.JsonPrimitive(
                    "AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED") &&
                value.getValue("independentOffsiteCustodyVerified")==kotlinx.serialization.json.JsonPrimitive(false) &&
                value.getValue("offsiteCustodyStatus")==kotlinx.serialization.json.JsonPrimitive("DEFERRED_UNVERIFIED")) {
                "Canonical nine-field local qualification identity required"
            }
            return kotlinx.serialization.json.JsonObject(candidateFields.associateWith { value.getValue(it) })
                .toString().toByteArray(Charsets.UTF_8)
        }
        /** An orphan room-native intent can predate C1 Active registration when native
         * RoomService loses its ACK. No later issuer/capture may overlook that case.
         * The original phase scope is the only authenticated artifact-root selector. */
        internal fun requireNoPendingMatrixRoomEffects(generation:String) {
            require(id.matches(generation))
            requireNoPendingBackupFaultEffects(generation)
            val control=BASE.resolve(generation).resolve("qualification-control")
            if(!Files.exists(control,NOFOLLOW_LINKS)) return
            ReleasePrivateFiles.directory(control)
            val phases=Files.list(control).use { stream ->
                stream.filter { it.fileName.toString().matches(Regex("phase-[a-f0-9]{24}\\.intent\\.json")) }
                    .limit(129).toList()
            }
            require(phases.size<=128) { "Unbounded retained qualification phase scopes" }
            for(phase in phases) {
                val scope=json.decodeFromString<QualificationControlScope>(ReleasePrivateFiles.read(phase,65536)
                    .decodeToString(throwOnInvalidSequence=true))
                require(scope.generationId==generation && scope.artifactRoot.startsWith("/mnt/media/p0-v3/"))
                val cases=Path.of(scope.artifactRoot)
                ReleasePrivateFiles.directory(cases)
                val entries=Files.list(cases).use { it.limit(4097).toList() }
                require(entries.size<=4096) { "Unbounded original Matrix case directory" }
                for(entry in entries) {
                    if(!Files.isDirectory(entry,NOFOLLOW_LINKS)) continue
                    ReleasePrivateFiles.directory(entry)
                    val proof=entry.resolve("owner-proofs")
                    if(!Files.exists(proof,NOFOLLOW_LINKS)) continue
                    ReleasePrivateFiles.directory(proof)
                    val intent=proof.resolve("livekit-room.intent.json")
                    if(Files.exists(intent,NOFOLLOW_LINKS)) {
                        val native=ReleasePrivateFiles.read(intent,65536)
                        val result=proof.resolve("livekit-room.result.json")
                        require(Files.exists(result,NOFOLLOW_LINKS)) {
                            "Unknown original Matrix room effect forbids issuer/capture continuation"
                        }
                        val bindingBytes=ReleasePrivateFiles.read(Path.of(scope.binding.path),1048576)
                        require(ReleaseLocks.sha256(bindingBytes)==scope.binding.sha256)
                        val binding=json.parseToJsonElement(bindingBytes.decodeToString(
                            throwOnInvalidSequence=true)).jsonObject
                        require(binding.getValue("generationId")==kotlinx.serialization.json.JsonPrimitive(generation))
                        val phaseName=binding.getValue("phase").jsonPrimitive.content
                        val candidate=NativeRestoredJourneys.canonicalCandidateSha256(
                            binding.getValue("candidate").jsonObject)
                        QualificationMatrixRoomActor.requireCompletedNativeWebRoom(
                            ReleasePrivateFiles.read(proof.resolve("livekit-room-prepare.intent.json"),8192),
                            native,ReleasePrivateFiles.read(result,65536),generation,phaseName,
                            scope.bundleSha256,candidate)
                    }
                }
            }
        }
        /** A successful *transport* ACK is retained even if later semantic proof
         * refuses. Empty command stdout is valid and hashed as SHA256(empty), not
         * treated as an absent ReleasePrivateFiles record. Unknown+ACK is foreign. */
        internal fun requireAcknowledgedBackupFaultStart(entry:Path,startBytes:ByteArray,
            startRecord:QualificationBackupFaultStartIntent) {
            require(!Files.exists(entry.resolve("start.uncertain.json"),NOFOLLOW_LINKS))
            val output=entry.resolve("start.stdout")
            require(output.toRealPath()==output && Files.isRegularFile(output,NOFOLLOW_LINKS) &&
                (Files.getAttribute(output,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==
                    com.sun.security.auth.module.UnixSystem().uid &&
                (Files.getAttribute(output,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                Files.getPosixFilePermissions(output,NOFOLLOW_LINKS)==
                    PosixFilePermissions.fromString("rw-------") && Files.size(output) in 0L..8192L)
            val bytes=Files.newInputStream(output,NOFOLLOW_LINKS).use { it.readNBytes(8193) }
            require(bytes.size<=8192)
            val ack=Json.parseToJsonElement(ReleasePrivateFiles.read(entry.resolve("start.ack.json"),4096)
                .decodeToString(throwOnInvalidSequence=true)).jsonObject
            require(ack.keys==setOf("schemaVersion","startIntentSha256","actualExit",
                "guardUnit","stdoutSha256") &&
                ack.getValue("schemaVersion")==kotlinx.serialization.json.JsonPrimitive(1) &&
                ack.getValue("actualExit")==kotlinx.serialization.json.JsonPrimitive(1) &&
                ack.getValue("startIntentSha256")==kotlinx.serialization.json.JsonPrimitive(
                    ReleaseLocks.sha256(startBytes)) &&
                ack.getValue("guardUnit")==kotlinx.serialization.json.JsonPrimitive(startRecord.guardUnit) &&
                ack.getValue("stdoutSha256")==kotlinx.serialization.json.JsonPrimitive(
                    ReleaseLocks.sha256(bytes))) {
                "Original backup guard command lacks its exact failed-exit ACK"
            }
        }
        /** Read-only selected-generation fault reconciliation. The original failed
         * guard is intentional; a missing native-start ACK or later semantic proof
         * is NOT permission to retry or synthesize an owner result. No lease recurses. */
        internal fun requireNoPendingBackupFaultEffects(generation:String) =
            requireNoPendingBackupFaultEffectsIn(BASE.resolve("qualification-schedule-fault"),generation)
        /** Testable pure file observer; production never accepts caller-selected roots. */
        internal fun requireNoPendingBackupFaultEffectsIn(root:Path,generation:String) {
            require(id.matches(generation))
            if(!Files.exists(root,NOFOLLOW_LINKS)) return
            ReleasePrivateFiles.directory(root)
            val entries=Files.list(root).use { it.limit(129).toList() }
            require(entries.size<=128) { "Unbounded original isolated backup fault fixtures" }
            val json=Json { ignoreUnknownKeys=false; encodeDefaults=true }
            for(entry in entries) {
                val fixtureId=entry.fileName.toString()
                require(fixtureId.matches(Regex("[a-f0-9]{24}")))
                ReleasePrivateFiles.directory(entry)
                val raw=ReleasePrivateFiles.read(entry.resolve("binding.json"),4096)
                val binding=json.decodeFromString<QualificationBackupFaultBinding>(
                    raw.decodeToString(throwOnInvalidSequence=true))
                require(binding.schemaVersion==1 && binding.purpose=="INTEGRITY_FAULT_ONLY" &&
                    binding.fixtureId==fixtureId && binding.fixtureId==QualificationBackupScheduleFault.fixtureId(
                        binding.generation,binding.invocationId,binding.bundleSha256) &&
                    binding.userId.toLong()==com.sun.security.auth.module.UnixSystem().uid &&
                    listOf(binding.bundleSha256,binding.candidateSha256,binding.controllerSha256,
                        binding.inventorySha256,binding.selectedDailyBindingSha256).all { hash.matches(it) })
                if(binding.generation!=generation) continue
                val intent=entry.resolve("intent.json")
                val start=entry.resolve("start.intent.json")
                val owner=entry.resolve("owner-result.json")
                if(listOf(intent,start,owner,entry.resolve("start.ack.json"),
                        entry.resolve("start.uncertain.json"),entry.resolve("start.stdout"))
                    .none { Files.exists(it,NOFOLLOW_LINKS) }) continue
                require(Files.exists(intent,NOFOLLOW_LINKS) && Files.exists(start,NOFOLLOW_LINKS) &&
                    Files.exists(owner,NOFOLLOW_LINKS) &&
                    Files.exists(entry.resolve("start.ack.json"),NOFOLLOW_LINKS) &&
                    Files.exists(entry.resolve("start.stdout"),NOFOLLOW_LINKS) &&
                    !Files.exists(entry.resolve("start.uncertain.json"),NOFOLLOW_LINKS) &&
                    Files.exists(entry.resolve("result.json"),NOFOLLOW_LINKS) &&
                    Files.exists(entry.resolve("failure.alert"),NOFOLLOW_LINKS) &&
                    !Files.exists(entry.resolve("slots"),NOFOLLOW_LINKS)) {
                    "Unknown original backup fault effect forbids issuer/capture continuation"
                }
                val startBytes=ReleasePrivateFiles.read(start,4096)
                val startRecord=json.decodeFromString<QualificationBackupFaultStartIntent>(
                    startBytes.decodeToString(throwOnInvalidSequence=true))
                requireAcknowledgedBackupFaultStart(entry,startBytes,startRecord)
                val ownerBytes=ReleasePrivateFiles.read(owner,4096)
                val complete=json.decodeFromString<QualificationBackupFaultOwnerResult>(
                    ownerBytes.decodeToString(throwOnInvalidSequence=true))
                val coreBytes=ReleasePrivateFiles.read(entry.resolve("result.json"),4096)
                val core=json.decodeFromString<QualificationBackupScheduleFaultResult>(
                    coreBytes.decodeToString(throwOnInvalidSequence=true))
                val original=json.decodeFromString<QualificationBackupScheduleFaultResult>(
                    ReleasePrivateFiles.read(intent,4096).decodeToString(throwOnInvalidSequence=true))
                val inventory=ReleasePrivateFiles.read(entry.resolve("inventory.json"),1048576)
                val alert=ReleasePrivateFiles.read(entry.resolve("failure.alert"),128)
                val (guardUnit,alertUnit)=QualificationBackupScheduleFault.instanceNames(
                    binding.controllerSha256,fixtureId,ReleaseLocks.sha256(raw))
                val rendered=QualificationBackupScheduleFault.renderTemplate(binding.controllerSha256,
                    binding.userId)
                require(startRecord.schemaVersion==1 && complete.schemaVersion==1 &&
                    original.schemaVersion==1 && core.schemaVersion==1 && core==original &&
                    core.status=="INVENTORY_SHA_MISMATCH" &&
                    core.expectedSha256==binding.inventorySha256 &&
                    core.observedSha256==ReleaseLocks.sha256(inventory) &&
                    original.beforeSha256==binding.inventorySha256 &&
                    startRecord.fixtureId==fixtureId && startRecord.bindingSha256==ReleaseLocks.sha256(raw) &&
                    startRecord.generation==generation && startRecord.bundleSha256==binding.bundleSha256 &&
                    startRecord.invocationId==binding.invocationId &&
                    startRecord.controllerSha256==binding.controllerSha256 &&
                    startRecord.guardUnit==guardUnit && startRecord.alertUnit==alertUnit &&
                    startRecord.beforeSha256==binding.inventorySha256 &&
                    startRecord.afterSha256==core.observedSha256 &&
                    startRecord.guardTemplateSha256==ReleaseLocks.sha256(rendered.getValue(
                        "p0v3-backup-fault-${binding.controllerSha256}@.service").encodeToByteArray()) &&
                    startRecord.alertTemplateSha256==ReleaseLocks.sha256(rendered.getValue(
                        "p0v3-backup-fault-alert-${binding.controllerSha256}@.service").encodeToByteArray()) &&
                    complete.status=="INVENTORY_SHA_MISMATCH" && complete.fixtureId==fixtureId &&
                    complete.bindingSha256==ReleaseLocks.sha256(raw) && complete.generation==generation &&
                    complete.bundleSha256==binding.bundleSha256 && complete.invocationId==binding.invocationId &&
                    complete.controllerSha256==binding.controllerSha256 &&
                    complete.startIntentSha256==ReleaseLocks.sha256(startBytes) &&
                    complete.guardUnit==guardUnit && complete.alertUnit==alertUnit &&
                    complete.guardTemplateSha256==startRecord.guardTemplateSha256 &&
                    complete.alertTemplateSha256==startRecord.alertTemplateSha256 &&
                    complete.guardResultSha256==ReleaseLocks.sha256(coreBytes) &&
                    complete.alertSha256==ReleaseLocks.sha256(alert) &&
                    alert.contentEquals(ReleaseLocks.sha256(raw).encodeToByteArray()) &&
                    complete.guardInvocationId.matches(Regex("[a-f0-9]{32}")) &&
                    complete.alertInvocationId.matches(Regex("[a-f0-9]{32}")) &&
                    complete.guardInvocationId!=complete.alertInvocationId && complete.slotCount==0) {
                    "Incomplete original isolated backup fault proof forbids issuer/capture continuation"
                }
            }
        }
        /** No file lock, RSS exclusion or native member is acquired by either assertion.
         * These are callable only on the SAME thread as the active owner callback. */
        internal fun requireHeldMatrixIssuerLease(generationId:String,bundleSha256:String,
            phase:String,sourceGenerationId:String?=null) {
            val lease=matrixLease.get() ?: error("No existing Matrix qualification lease")
            val runtime=lease.runtime
            require(runtime.base==BASE && runtime.runtimeBase==PrivateDeployment.BASE &&
                runtime.generationLockHeld.get() && runtime.mutationHeld.get() &&
                lease.context.permitsIssuer(generationId,bundleSha256,phase,sourceGenerationId))
            RecoveryDeadline.remainingMillis()
            requireNoPendingMatrixRoomEffects(generationId)
            PrivateDeployment.requireHeldNativeCohort(lease.context.members,runtime.runtimeBase)
        }
        internal fun requireHeldMatrixCaptureLease(generationId:String,bundleSha256:String) {
            val lease=matrixLease.get() ?: error("No existing Matrix capture lease")
            val runtime=lease.runtime
            require(runtime.base==BASE && runtime.runtimeBase==PrivateDeployment.BASE &&
                runtime.generationLockHeld.get() && runtime.mutationHeld.get() &&
                lease.context.permitsCapture(generationId,bundleSha256))
            RecoveryDeadline.remainingMillis()
            requireNoPendingMatrixRoomEffects(generationId)
            // Payload selection precedes the later cold-frozen member cohort.
        }
        fun real() = GenerationRuntime(BASE, PrivateDeployment.BASE, { bindings -> NativeGenerationBackend(bindings) }, { store ->
            val mem = Files.readAllLines(Path.of("/proc/meminfo")).single { it.startsWith("MemAvailable:") }
                .trim().split(Regex("\\s+"))
            require(mem.size == 3 && mem[2] == "kB") { "Unknown available-memory measurement" }
            GenerationCapacity(mem[1].toLong() / 1024, Files.getFileStore(PrivateDeployment.BASE).usableSpace / 1048576,
                RuntimeLockBudget.available(PrivateRootfulCommands(store = store), store))
        })
        fun realPortable(installation: PortableOwnedInstall): GenerationRuntime {
            val context = installation.context
            require(!context.detachedFixture)
            return GenerationRuntime(context.generationBase, context.memberBase,
                { error("Portable Quadlet owners cannot enter the direct Podman generation backend") },
                { error("Use the selected portable capacity census, never the historical backend") },
                portableInstall = installation)
        }
        /** Entire dedicated native store: every process must belong to a sealed,
         * accounted generation, including exact bidirectional name/label binding. */
        internal fun selectedNativeContainers(owners:List<RuntimeCapacityCensus.Member>,
            observed:List<RuntimeCapacityCensus.Container>):Boolean {
            if (owners.map { it.spec.name }.distinct().size!=owners.size ||
                observed.map { it.name }.distinct().size!=observed.size) return false
            val names=owners.flatMap { owner -> owner.spec.processes.map { p ->
                "p0v3-live-${owner.spec.name}-${p.id}" to owner
            } }.toMap()
            if (names.size!=owners.sumOf { it.spec.processes.size }) return false
            return observed.all { row ->
                val owner=names[row.name]
                owner!=null && row.member==owner.spec.name && row.fingerprint==owner.fingerprint &&
                    row.state in setOf("created","configured","running","exited")
            }
        }
        fun validateScope(request: GenerationRequest,
            portable: PortableInstallContext? = request.portable?.let(PortableInstallContract::reopen)): List<GenerationMember> =
            Scope.ordered(request,portable)
        fun request(path: Path): GenerationRequest = json.decodeFromString(privateInput(path).decodeToString(throwOnInvalidSequence = true))
        /** Serialize an actual transport exit before inspecting its semantics;
         * never infer an ACK from stdout or mix untyped JSON values. */
        internal fun reviewedDerivedTransportAck(code:Int,output:ByteArray):ByteArray =
            json.encodeToString(mapOf("exitCode" to code.toString(),
                "stdoutSha256" to ReleaseLocks.sha256(output),
                "stdoutBytes" to output.size.toString())).encodeToByteArray()
        fun privateInput(path: Path): ByteArray {
            val file = path.toAbsolutePath().normalize()
            require(file.toRealPath() == file && (Files.getAttribute(file, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid &&
                (Files.getAttribute(file, "unix:nlink", NOFOLLOW_LINKS) as Number).toInt() == 1) { "Owned single-link request required" }
            return ReleaseLocks.privateBytes(file)
        }
    }

    private fun directory(path: Path) {
        require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
            Files.isDirectory(path, NOFOLLOW_LINKS) && Files.getPosixFilePermissions(path) == privateDir &&
            (Files.getAttribute(path, "unix:uid") as Number).toLong() == UnixSystem().uid) { "Owned private generation directory required" }
    }
    private fun data(path: Path): ByteArray {
        require(path.toRealPath() == path && (Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid &&
            (Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS) as Number).toInt() == 1) { "Owned unlinked generation input required" }
        return ReleaseLocks.privateBytes(path)
    }
    private fun save(path: Path, text: String) = save(path, text.toByteArray())
    private fun save(path: Path, encoded: ByteArray) {
        require(encoded.size in 1..1048576) { "Generation record exceeds bound" }
        FileChannel.open(path, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(privateFile)).use {
            val bytes = ByteBuffer.wrap(encoded)
            while (bytes.hasRemaining()) it.write(bytes)
            it.force(true)
        }
        FileChannel.open(path.parent, READ).use { it.force(true) }
    }
    private val generationLockHeld = ThreadLocal.withInitial { false }
    private val mutationHeld = ThreadLocal.withInitial { false }
    private fun <T> locked(action: () -> T): T {
        require(base.isAbsolute && base.normalize() == base && base.parent.toRealPath() == base.parent &&
            (Files.getAttribute(base.parent, "unix:uid") as Number).toLong() == UnixSystem().uid &&
            Files.getPosixFilePermissions(base.parent).none { it.name == "GROUP_WRITE" || it.name == "OTHERS_WRITE" }) {
            "Protected generation parent required"
        }
        if (!Files.exists(base, NOFOLLOW_LINKS)) Files.createDirectory(base, PosixFilePermissions.asFileAttribute(privateDir))
        directory(base)
        if (generationLockHeld.get()) return action() // Same instance/thread, never a second file lock.
        val lock = base.resolve("generation.lock")
        return JvmNativeLockGate.with(lock) {
            FileChannel.open(lock, setOf(CREATE, READ, WRITE, NOFOLLOW_LINKS), PosixFilePermissions.asFileAttribute(privateFile)).use { channel ->
                require(Files.getPosixFilePermissions(lock) == privateFile &&
                    (Files.getAttribute(lock, "unix:uid") as Number).toLong() == UnixSystem().uid &&
                    (Files.getAttribute(lock, "unix:nlink") as Number).toInt() == 1) { "Unsafe generation lock" }
                channel.lock().use {
                    generationLockHeld.set(true)
                    try { action() } finally { generationLockHeld.remove() }
                }
            }
        }
    }
    private fun <T> withMatrixLease(context:MatrixLeaseContext,action:()->T):T {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE && generationLockHeld.get() &&
            mutationHeld.get() && matrixLease.get()==null &&
            id.matches(context.generationId) && hash.matches(context.bundleSha256) &&
            (context.sourceGenerationId==null || id.matches(context.sourceGenerationId)) &&
            context.kind in setOf("INSTALL","RESTORE","CAPTURE"))
        matrixLease.set(ActiveMatrixLease(this,context))
        try { return action() } finally { matrixLease.remove() }
    }
    private fun <T> mutating(action: () -> T): T {
        if (mutationHeld.get()) {
            require(generationLockHeld.get()) { "Nested mutation lost its generation exclusion lock" }
            return action() // RSS + generation lock and original deadline remain held by this thread.
        }
        require(!generationLockHeld.get()) { "Cannot acquire RSS exclusion beneath an observation-only generation lock" }
        return RecoveryDeadline.within {
            GenerationRssOperations(base, rssSchedule).withExclusion {
                locked {
                    mutationHeld.set(true)
                    try { action() } finally { mutationHeld.remove() }
                }
            }
        }
    }

    /** One low-scope, owned canonical test lifecycle. No release bundle or retained stack is started. */
    fun canonicalDisposableTest(generation: String, operation: String, enrollmentSha256: String? = null,
        imageId: String? = null): CanonicalDisposableMaintenance.Report = mutating {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE && portableInstall == null)
        require(operation in setOf("check", "open", "reuse", "reconcile"))
        if (operation == "check") require(generation == "-" && enrollmentSha256 == null && imageId == null)
        else require(id.matches(generation) && generation !in setOf("q-554881a7efb0", "q-78ad263757f6") &&
            InstallationNetworkLedger.absent(base.resolve(generation))) { "Canonical disposable test cannot target a release generation" }
        // Maintenance independently checks the original Python parent/workspace inode,
        // exact record/store, per-run lock, floors, occupancy and native ACKs.
        CanonicalDisposableMaintenance.run(CanonicalDisposableMaintenance.workspace, generation, operation,
            PrivateRootfulCommands(45, RuntimeStore.CANONICAL_V2), enrollmentSha256, imageId)
    }

    /** Existing journey stop/apply uses only acknowledged members of the original stage. */
    fun legacyDisposableJourney(spec: PrivateDeploymentSpec, restart: Boolean): List<RuntimeStatus> = mutating {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE && portableInstall == null && spec.store == RuntimeStore.LEGACY)
        val generation = spec.name.take(14)
        val ledger = DisposableTestAdmission.legacyReuse(generation)
        val expected = requireNotNull(ledger.plan.bundleSha256)
        val (bundle, specs) = load(generation, expected)
        require(specs.single { it.name == spec.name } == spec && bundle.request.store == RuntimeStore.LEGACY &&
            ledger.plan == DisposableTestAdmission.plan(bundle, expected, ledger.plan.enrollmentSha256)) {
            "Legacy test restart differs from its original sealed contract"
        }
        val root = base.resolve(generation)
        requireLegacyStageAcknowledged(root, expected)
        require(InstallationNetworkLedger.absent(root.resolve("isolate.intent.json"))) {
            "Legacy test cannot restart after failed or attempted isolation"
        }
        val pin = bundle.members.single { it.spec.name == spec.name }
        PrivateDeployment.withOrderedNativeLocks(listOf(spec.name), runtimeBase) {
            PrivateDeployment.requireHeldNativeCohort(listOf(spec.name), runtimeBase)
            DisposableTestAdmission.requireCurrent(ledger, allowJourneyChild = true)
            DisposableTestAdmission.requirePreparedPaths(DisposableTestAdmission.workspace.resolve(generation), bundle, expected)
            val runtime = PrivateDeployment.real(mapOf(spec.name to pin.runtimeFingerprint), disposable = ledger, disposableReuse = true)
            if (restart) runtime.apply(spec) else runtime.stop(spec)
        }
    }

    /** Read-only legacy test admission; does not create a generation or claim a workspace. */
    fun checkLegacyDisposable() {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE && portableInstall == null)
        DisposableTestAdmission.requireLegacyWorkspaceOwner()
        ReleasePrivateFiles.directory(base)
        ReleasePrivateFiles.directory(runtimeBase)
        PrivateDeployment.real().checkDisposableStore()
        val available = capacity(RuntimeStore.LEGACY)
        require(available.availableMemoryMiB >= 16384 && available.usableDiskMiB >= 10240 &&
            available.availableRuntimeLocks > 0) { "Legacy disposable test resource floors are not met" }
    }

    fun reclaimLegacyDisposable(generation: String, enrollmentSha256: String, cause: String): LegacyDisposableResourceReclaimer.Result {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE && portableInstall == null &&
            id.matches(generation) && generation !in setOf("q-554881a7efb0", "q-78ad263757f6"))
        val selected = DisposableTestAdmission.legacyRetirement(generation, enrollmentSha256, cause)
        return mutating {
            selected.recheck()
            val expected = selected.bundleSha
            if (expected == null) {
                fun noAttempt() {
                    require(mutationHeld.get() && generationLockHeld.get())
                    selected.recheck()
                    DisposableTestAdmission.requireNoLegacyTargets(base, runtimeBase, generation)
                }
                LegacyDisposableResourceReclaimer.clearNoAttempt(generation, enrollmentSha256,
                    requireNotNull(selected.noAttemptEvidenceSha), ::noAttempt)
            } else reclaimLegacyStopped(selected, expected, allowFirstIsolation = cause == "ABANDONED")
        }
    }

    private fun requireLegacyStageAcknowledged(root: Path, expected: String) {
        val intent = json.decodeFromString<GenerationIntent>(data(root.resolve("stage.intent.json")).decodeToString())
        val stage = json.decodeFromString<GenerationOutcome>(data(root.resolve("stage.result.json")).decodeToString())
        require(intent == GenerationIntent("stage", expected) && stage.action == "stage" && stage.passed && stage.bundleSha256 == expected) {
            "Legacy test stage lacks an acknowledged original result"
        }
    }

    /** Bind the separately owned legacy retirement actuator to a stopped, sealed test cohort.
     * A fully ACKed abandoned run can have a first isolation; a prior intent is never replayed. */
    private fun reclaimLegacyStopped(selected: DisposableTestAdmission.LegacyRetirement,
        expected: String, allowFirstIsolation: Boolean): LegacyDisposableResourceReclaimer.Result {
        val generation = selected.generation
        val (bundle, specs) = load(generation, expected)
        require(bundle.request.store == RuntimeStore.LEGACY && bundle.recoverySourceArchiveSha256 == null &&
            bundle.recoverySourceKopia == null && bundle.ownedUpdate == null && bundle.request.managedLanes == null &&
            bundle.request.forgejoCi == null && bundle.request.rssPlan == null &&
            specs.isNotEmpty() && specs.all { it.store == RuntimeStore.LEGACY &&
                it.executionBackend == RuntimeExecutionBackend.DIRECT_PODMAN_V1 && it.ingress == null && it.nativeIngress == null }) {
            "Legacy disposable retirement cannot adopt other generations or restore/rollback lineage"
        }
        val ledger = DisposableTestResourceLedger.open(selected.root, selected.enrollmentSha)
        require(ledger.plan == DisposableTestAdmission.plan(bundle, expected, selected.enrollmentSha)) {
            "Legacy disposable resource plan changed"
        }
        val root = base.resolve(generation)
        val members = specs.map { it.name }.toSet()
        return PrivateDeployment.withOrderedNativeLocks(specs.map { it.name }, runtimeBase) {
            fun verifyScope() {
                require(mutationHeld.get() && generationLockHeld.get())
                PrivateDeployment.requireHeldNativeCohort(members, runtimeBase)
                selected.recheck()
                DisposableTestAdmission.requirePreparedPaths(selected.root, bundle, expected)
            }
            verifyScope()
            val stopped = DisposableTestAdmission.requireLegacyIsolation(root, expected, members, allowFirstIsolation) {
                verifyScope()
                requireLegacyStageAcknowledged(root, expected)
                require(selected.stageDirectlyAcknowledged && ledger.read().all { it.state == DisposableTestResourceLedger.State.ACKNOWLEDGED }) {
                    "Legacy abandoned run did not finish its original stage; no safe first isolation"
                }
                isolateLocked(generation, expected)
            }
            val inputs = bundle.members.associate { it.spec.name to it.runtimeFingerprint }
            fun recheck() {
                verifyScope()
                require(DisposableTestAdmission.requireLegacyIsolation(root, expected, members, false) { error("Not admitted") } == stopped &&
                    load(generation, expected).first == bundle)
                specs.forEach { spec ->
                    val fence = RuntimeMaintenance.read(runtimeBase.resolve(spec.name), inputs.getValue(spec.name))
                    require(fence != null && fence.id == stopped.fences.getValue(spec.name) &&
                        fence.reason == "update" && fence.stageTarget == null) { "Legacy test stop/activation fence changed" }
                }
            }
            recheck()
            val runtime = backend(bundle)
            specs.forEach { spec ->
                require(runtime.audit(spec, false).statuses.all { it.state in setOf("exited", "completed", "created", "absent") }) {
                    "Legacy test container remains active or unobserved"
                }
            }
            val commands = PrivateRootfulCommands(45, RuntimeStore.LEGACY)
            LegacyDisposableResourceReclaimer.reclaim(ledger, commands, ::recheck).also { recheck() }
        }
    }

    /** Read-only locked preflight. A native observation is NOT a terminal ACK. */
    fun observeFailedPreparation(generation:String,census:ActivationInput):PreparationTerminalDisposition = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE && generation.matches(id) &&
            census.sha256.matches(hash))
        val root=base.resolve(generation)
        directory(root)
        GenerationPreparationTerminalDisposition.observe(root,census)
    }

    /** Differential read-only terminal observation, no attempted effect. */
    fun observeFailedPreparationPair(generation:String,census:ActivationInput):
        Pair<PreparationTerminalDisposition,PreparationTerminalDisposition> = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE && generation.matches(id) &&
            census.sha256.matches(hash))
        val root=base.resolve(generation)
        directory(root)
        GenerationPreparationTerminalDisposition.observePair(root,census)
    }

    /** Independently close an unsealed failed preparation. This is a native
     * read-only absence census and a one-use disposition, not a preparation
     * retry, successful result or permission to transplant member inputs. */
    fun terminalizeFailedPreparation(generation:String,census:ActivationInput):PreparationTerminalDisposition = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE && generation.matches(id) &&
            census.sha256.matches(hash))
        val root=base.resolve(generation)
        directory(root)
        GenerationPreparationTerminalDisposition.record(root,census)
    }

    /** Separately records an attempted v2 pre-effect refusal. NOT terminal
     * success: this cannot un-fence inventory, identity or a fresh request. */
    fun recordFailedPreparationV2PreEffect(generation:String,census:ActivationInput,
        refusalLog:ActivationInput):PreparationTerminalV2PreEffectRefusal = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE && generation.matches(id) &&
            listOf(census,refusalLog).all { it.sha256.matches(hash) })
        val root=base.resolve(generation)
        directory(root)
        GenerationPreparationTerminalDisposition.recordV2PreEffectRefusal(root,census,refusalLog)
    }

    /** Independent locked read-only verification of a separately passed
     * terminal record. Cannot create or amend any historical receipt. */
    fun verifyFailedPreparationTerminal(generation:String,census:ActivationInput,
        terminal:ActivationInput):PreparationTerminalDisposition = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE && generation.matches(id) &&
            listOf(census,terminal).all { it.sha256.matches(hash) })
        val root=base.resolve(generation)
        directory(root)
        GenerationPreparationTerminalDisposition.verify(root,census,terminal)
    }

    /** Distinct one-use v3 journal after source+native-checked v2 refusal
     * disposition. No old member/controller/result is rewritten or retried. */
    fun terminalizeAfterV2PreEffect(generation:String,census:ActivationInput,
        refusal:ActivationInput):PreparationTerminalDisposition = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE && generation.matches(id) &&
            listOf(census,refusal).all { it.sha256.matches(hash) })
        val root=base.resolve(generation)
        directory(root)
        GenerationPreparationTerminalDisposition.terminalizeAfterV2Refusal(root,census,refusal)
    }

    /** A *distinct* terminal operation after a separately evidenced false
     * original terminal result. Never replays the first intent. */
    fun reconcileFailedPreparationTerminal(generation:String,census:ActivationInput,
        priorIntent:ActivationInput,priorResult:ActivationInput):PreparationTerminalDisposition = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE && generation.matches(id) &&
            listOf(census,priorIntent,priorResult).all { it.sha256.matches(hash) })
        val root=base.resolve(generation)
        directory(root)
        GenerationPreparationTerminalDisposition.reconcileFailed(root,census,priorIntent,priorResult)
    }

    fun issueManagedPiSubscriptionCustody(generation: String): String = mutating {
        require(base == BASE && generation == "q-5962a9fda75b" &&
            !Files.exists(base.resolve(generation), NOFOLLOW_LINKS))
        ManagedPiSubscriptionCustody.issue().also { require(ManagedPiSubscriptionCustody.verify() == it) }
    }
    fun issueManagedPiScriptRevision(generation: String): String = mutating {
        require(base == BASE && generation == "q-5962a9fda75b" &&
            !Files.exists(base.resolve(generation), NOFOLLOW_LINKS))
        ManagedPiSubscriptionCustody.issueScriptRevision()
    }
    fun verifyManagedPiSubscriptionCustody(generation: String): String = locked {
        require(base == BASE && generation == "q-5962a9fda75b")
        ManagedPiSubscriptionCustody.verify()
    }
    fun issueManagedPiRecoveryAuthority(source: String, target: String): ActivationInput = mutating {
        require(base == BASE && source == "q-5962a9fda75b" && target.matches(id))
        GenerationR9ManagedRecoveryAuthority.issue(source,target)
    }
    fun issueManagedPiSubscriptionPlan(generation: String, controller: String): ActivationInput = mutating {
        require(base == BASE && generation.matches(id))
        if (Files.exists(base.resolve(generation), NOFOLLOW_LINKS)) {
            val root = base.resolve(generation)
            if (Files.exists(root.resolve(GenerationCiMemberPreEffectContinuation.FILE),NOFOLLOW_LINKS))
                GenerationCiMemberPreEffectContinuation.verify(root,GenerationCiMemberPreEffectContinuation.binding(root),
                    beforeEffects=true)
            else GenerationCiPreEffectContinuation.verify(root, GenerationCiPreEffectContinuation.binding(root), beforeEffects = true)
        }
        GenerationR9ManagedPlan.issue(generation, controller)
    }

    /** Local-only age recipient is authorized before first Bao startup. This
     * never implies off-host owner receipt or an acknowledged Bao export. */
    fun issueLocalBaoRecipient(generation: String): ActivationInput = mutating {
        require(base == BASE && generation == "q-5962a9fda75b" &&
            !Files.exists(base.resolve(generation), NOFOLLOW_LINKS))
        OwnerRecoveryAgeIdentity.issue(generation).also {
            require(OwnerRecoveryAgeIdentity.verifyLocal(generation) == it)
        }
    }
    fun issueLocalBaoRecipientAfterInvalidRedirect(generation: String): ActivationInput = mutating {
        require(base == BASE && generation == "q-5962a9fda75b" &&
            !Files.exists(base.resolve(generation), NOFOLLOW_LINKS))
        OwnerRecoveryAgeIdentity.issueAfterInvalidRedirect(generation).also {
            require(OwnerRecoveryAgeIdentity.verifyLocal(generation) == it)
        }
    }
    /** First original local-only owner age source for a successor, not the
     * abandoned preparation's already-attempted v1 or v2 identity. */
    fun issueFreshLocalBaoRecipient(generation: String): ActivationInput = mutating {
        require(base == BASE && generation in setOf("q-5712d9335843", "q-dd36ebcf43ef", "q-4d3c1cb287e5", GenerationAfterNativeImportLineage.generation,
            GenerationAfterCapacityRefusalLineage.generation,GenerationAfterQ273Lineage.generation,
            GenerationAfterQ583Lineage.generation,GenerationAfterQ9bLineage.generation,
            GenerationAfterQ07Lineage.generation,GenerationAfterQ74Lineage.generation) &&
            !Files.exists(base.resolve(generation), NOFOLLOW_LINKS))
        GenerationPreparationTerminalDisposition.requireClosedForNewSource(generation)
        GenerationAfterNativeImportLineage.beforeSourceIssue(generation)
        GenerationAfterCapacityRefusalLineage.beforeSourceIssue(generation)
        GenerationAfterQ273Lineage.beforeSourceIssue(generation)
        GenerationAfterQ583Lineage.beforeSourceIssue(generation)
        GenerationAfterQ9bLineage.beforeSourceIssue(generation)
        GenerationAfterQ07Lineage.beforeSourceIssue(generation)
        GenerationAfterQ74Lineage.beforeSourceIssue(generation)
        OwnerRecoveryAgeIdentity.issueFreshV3(generation).also {
            require(OwnerRecoveryAgeIdentity.verifyLocal(generation) == it)
        }
    }
    fun verifyLocalBaoRecipient(generation: String): ActivationInput = locked {
        require(base == BASE && generation in setOf("q-5962a9fda75b", "q-5712d9335843", "q-dd36ebcf43ef", "q-4d3c1cb287e5", GenerationAfterNativeImportLineage.generation,
            GenerationAfterCapacityRefusalLineage.generation,GenerationAfterQ273Lineage.generation,
            GenerationAfterQ583Lineage.generation,GenerationAfterQ9bLineage.generation,
            GenerationAfterQ07Lineage.generation,GenerationAfterQ74Lineage.generation))
        OwnerRecoveryAgeIdentity.verifyLocal(generation)
    }

    /** Shared parent-controller exclusion for independently supervised managed-lane
     * operations. Never acquire an ad-hoc broker lock instead of the release's RSS,
     * generation and ordered native member locks. This does NOT grant an operation:
     * the caller must independently attest active ownership, identity and capacity.
     */
    fun <T> withManagedLaneControlLocks(bundle: GenerationBundle, action: () -> T): T = mutating {
        val generation = bundle.request.id
        require(id.matches(generation) && bundle.request.managedLanes != null &&
            base == BASE && bundle.request.store == RuntimeStore.CANONICAL_V2)
        val root = base.resolve(generation)
        require(root.toRealPath() == root && ReleaseLocks.sha256(ReleasePrivateFiles.read(root.resolve("bundle.json"))) ==
            ReleaseLocks.sha256(json.encodeToString(bundle).toByteArray()))
        GenerationRssOperations(base, rssSchedule).requireWritableGeneration(root)
        SiteOwnerships.checkSealed(bundle)
        PrivateDeployment.withOrderedNativeLocks(bundle.request.members.map { it.name }, runtimeBase) { action() }
    }

    /** Safe terminal-observation callback for a LOST Kopia outcome. The immutable
     * original worker create ACK is mandatory; the callback may produce separate
     * read-only evidence, never rewrite the original result or clear a pending fence.
     * Missing historical create ACKs remain unresolved, not reconstructed from ps.
     */
    fun <T> withKopiaTerminalReferenceExclusion(generation: String, expected: String,
        operationId: String, kind: String, action: (KopiaTerminalExclusion) -> T): T = mutating {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE && kind in setOf("snapshot", "retention"))
        val (bundle, specs) = load(generation, expected, checkLiveInputs = false)
        require(bundle.request.store == RuntimeStore.CANONICAL_V2 && specs.isNotEmpty())
        PrivateDeployment.withOrderedNativeLocks(specs.map { it.name }, runtimeBase) {
            GenerationKopiaTerminalExclusion.withExcludedWriters(base.resolve(generation), generation,
                expected, operationId, kind,
                { RuntimeCapacityCensus().snapshot(RuntimeStore.CANONICAL_V2) }, action)
        }
    }

    private fun ordered(request: GenerationRequest): List<GenerationMember> = validateScope(request, portableInstall?.context)

    private fun admitRecoveryScratch(request: GenerationRequest, measured: GenerationCapacity, copies: Int) {
        require(measured.usableDiskMiB >= request.diskHeadroomMiB) { "Insufficient protected recovery headroom" }
        // The helper includes the absolute floor; preserve any stricter caller headroom too.
        val extraHeadroom = maxOf(0L, Math.subtractExact(request.diskHeadroomMiB,
            RecoveryCapsule.PROTECTED_HEADROOM / 1048576L))
        val available = Math.multiplyExact(Math.subtractExact(measured.usableDiskMiB, extraHeadroom), 1048576L)
        RecoveryCapsule.admitScratch(request.recoveryStateReservationMiB ?: request.diskReservationMiB, copies, available)
    }

    internal object Scope {
    fun ordered(request: GenerationRequest, portable: PortableInstallContext? = null): List<GenerationMember> {
        require(request.portable == portable?.binding)
        if (portable != null) require(request.id == portable.generation && request.candidateSha256 == portable.candidateSha256 &&
            request.releaseCandidateSha256 == portable.candidateSha256 && request.store == RuntimeStore.CANONICAL_V2 &&
            request.members == listOf(GenerationMember(portable.member)) && request.q07CurrentAfterQ74 == null &&
            request.rssPlan?.portableInert != false) { "Foreign portable generation scope" }
        request.baoBootstrapOperation?.also { operation ->
            operation.validate(request.id,portable)
            require(request.store == RuntimeStore.CANONICAL_V2 &&
                request.recoveryStateReservationMiB == null && request.recoveredBaoOriginal == null) {
                "Fresh Bao init authority cannot be projected into an isolated RESTORE target"
            }
        }
        request.recoveredBaoOriginal?.also { source ->
            require(request.baoBootstrapOperation == null && request.recoveryStateReservationMiB != null &&
                source.sha256.matches(Regex("[a-f0-9]{64}")) &&
                Path.of(source.path).normalize() == Path.of(source.path) &&
                source.path.matches(Regex("/mnt/media/p0-v3/release-generations/q-[a-f0-9]{12}/bao-custody/q-[a-f0-9]{12}-original-issuer\\.result\\.json"))) {
                "RESTORE Bao may reference only an original sealed result, never reinit"
            }
        }
        GenerationManagedComponents.validate(request,portable)
        require(request.schemaVersion == 1 && id.matches(request.id) && hash.matches(request.candidateSha256) &&
            (request.releaseCandidateSha256 == null || hash.matches(request.releaseCandidateSha256)) &&
            request.purpose == (if (portable == null) "private-component-integration" else "portable-private-install") &&
            request.members.size in 1..64 &&
            request.memoryHeadroomMiB in 16384..1048576 && request.diskHeadroomMiB in 10240..10485760 &&
            request.diskReservationMiB in 1024..10485760) { "Invalid private generation scope or capacity policy" }
        require(request.recoveryStateReservationMiB == null ||
            request.recoveryStateReservationMiB in 1024..request.diskReservationMiB) { "Invalid original recovery payload reservation" }
        request.q07CurrentAfterQ74?.let { pin ->
            GenerationFreshRetainedSuccessorSource.retained(request.id,pin)
            require(request.store==RuntimeStore.CANONICAL_V2 &&
                request.candidateSha256==request.releaseCandidateSha256 &&
                request.freshPlankaActorGrant!=null && request.recoveryStateReservationMiB==null)
        }
        val members = request.members.associateBy { it.name }
        require(members.size == request.members.size && members.keys.all {
            it.startsWith("${request.id}-") && it.matches(Regex("q-[a-f0-9]{12}-[a-z][a-z0-9-]{0,23}")) && it.length <= 40
        }) { "Only fresh q-generation member namespaces are permitted" }
        val result = mutableListOf<GenerationMember>()
        val active = mutableSetOf<String>()
        val done = mutableSetOf<String>()
        fun visit(name: String) {
            if (name in done) return
            require(active.add(name)) { "Generation dependency cycle" }
            val member = members.getValue(name)
            require(member.dependencies.distinct().size == member.dependencies.size &&
                member.dependencies.all { it in members && it != name }) { "Invalid generation dependency" }
            member.dependencies.sorted().forEach(::visit)
            active.remove(name); done.add(name); result += member
        }
        members.keys.sorted().forEach(::visit)
        return result
    }
    }
    private fun pin(member: GenerationMember): Pair<GenerationPin, PrivateDeploymentSpec> {
        directory(runtimeBase)
        val manifest = data(runtimeBase.resolve("${member.name}.json"))
        val spec = Json.decodeFromString<PrivateDeploymentSpec>(manifest.decodeToString(throwOnInvalidSequence = true))
        val portable = portableInstall?.context
        require(spec.name == member.name && spec.fragmentBinding?.portable == portable?.binding) { "Foreign deployment manifest" }
        PrivateDeployment.validate(spec,portable)
        val root = runtimeBase.resolve(spec.name)
        directory(root)
        val hashes = PrivateDeployment.inputNames(spec).associateWith { ReleaseLocks.sha256(data(root.resolve(it))) }
        return GenerationPin(member, ReleaseLocks.sha256(manifest), hashes, PrivateDeployment.expectedFingerprint(spec, hashes,portable), spec) to spec
    }
    private fun reservation(specs: List<PrivateDeploymentSpec>, request: GenerationRequest): Long {
        val budget = request.workingBudget
        if (budget == null) return specs.sumOf { spec ->
            spec.processes.filterNot { it.oneShot }.sumOf { it.memoryMiB.toLong() } +
                (spec.processes.filter { it.oneShot }.maxOfOrNull { it.memoryMiB } ?: 0)
        }
        require(request.store == RuntimeStore.CANONICAL_V2 && request.releaseCandidateSha256 != null &&
            budget.evidence.path in setOf(
                "/mnt/media/p0-v3/release-bootstrap-anchors/workload/${request.id}/envelope.json",
                "/mnt/media/p0-v3/release-bootstrap-anchors/workload/${request.id}/envelope-v2.json",
                "/mnt/media/p0-v3/release-bootstrap-anchors/workload/${request.id}/envelope-v3.json",
                "/mnt/media/p0-v3/release-bootstrap-anchors/workload/${request.id}/envelope-v4.json",
                "/mnt/media/p0-v3/release-bootstrap-anchors/workload/${request.id}/envelope-v5.json") &&
            ReleaseLocks.sha256(privateInput(Path.of(budget.evidence.path))) == budget.evidence.sha256) {
            "Unsealed fresh whole-generation workload evidence"
        }
        if (budget.scope in setOf("r9-full-private-incremental-first-start",
                "r10-full-private-incremental-first-start"))
            GenerationWorkingEnvelopeIssuer.verify(request, specs)
        return GenerationCapacityPlanner.plan(specs,request.diskReservationMiB,budget).install.memoryMiB
    }
    private fun load(generation: String, expected: String, checkLiveInputs: Boolean = true): Pair<GenerationBundle, List<PrivateDeploymentSpec>> {
        require(id.matches(generation) && hash.matches(expected)) { "Invalid generation binding" }
        val root = base.resolve(generation); directory(root)
        val bytes = data(root.resolve("bundle.json"))
        require(ReleaseLocks.sha256(bytes) == expected) { "Generation bundle changed" }
        val bundle = json.decodeFromString<GenerationBundle>(bytes.decodeToString(throwOnInvalidSequence = true))
        if (checkLiveInputs && bundle.assemblySha256 != null) {
            val predecessor = bundle.request.predecessorDisposition
            val memberPredecessor = bundle.request.memberPredecessorDisposition
            val resultFile = if (memberPredecessor != null) GenerationCiMemberPreEffectContinuation.RESULT else
                if (predecessor == null) "assembly.result.json" else GenerationCiPreEffectContinuation.RESULT
            val intentFile = if (memberPredecessor != null) GenerationCiMemberPreEffectContinuation.INTENT else
                if (predecessor == null) "assembly.intent.json" else GenerationCiPreEffectContinuation.INTENT
            if (predecessor != null) GenerationCiPreEffectContinuation.verify(root, predecessor)
            if (memberPredecessor != null) GenerationCiMemberPreEffectContinuation.verify(root,memberPredecessor)
            val result = json.decodeFromString<AssemblyPreparationOutcome>(data(root.resolve(resultFile)).decodeToString())
            require(result.passed && result.bundleSha256 == expected && result.assemblySha256 == bundle.assemblySha256 &&
                bundle.assemblySha256 == ReleaseLocks.sha256(data(root.resolve(intentFile)))) { "Incomplete or foreign assembly preparation" }
        }
        require(bundle.request.id == generation && bundle.request.portable == portableInstall?.context?.binding) { "Foreign generation bundle" }
        if (portableInstall != null) return loadPortable(bundle,root,expected,checkLiveInputs)
        bundle.request.abandonedPreparation?.let { lineage ->
            if (generation==Q07PartialInstalledUnitTerminal.generation ||
                generation==Q74ImportedImageInstalledUnitTerminal.generation)
                AbandonedPreparationLineages.inspectRetained(bundle,lineage)
            else AbandonedPreparationLineages.inspect(generation,
                requireNotNull(bundle.request.releaseCandidateSha256),lineage)
        }
        if (generation == "q-4d3c1cb287e5") {
            val prior=ManagedPreUnitNoStartTerminal.verify(requireNotNull(bundle.request.failedPreUnitStagePredecessor))
            val image=GenerationNormalizedWorklaneImage.requireSelected(bundle.request.managedLanes?.native?.imageArchive)
            require(prior.predecessorPreparedNoStartSha256==
                requireNotNull(bundle.request.preparedNoStartPredecessor).sha256 &&
                prior.priorFailedPreparationTerminalSha256==
                requireNotNull(bundle.request.abandonedPreparation).terminal.sha256 &&
                image==bundle.request.managedLanes?.native?.imageArchive)
        } else if (generation !in setOf(GenerationAfterNativeImportLineage.generation,
                GenerationAfterCapacityRefusalLineage.generation,GenerationAfterQ273Lineage.generation,
                GenerationAfterQ583Lineage.generation,GenerationAfterQ9bLineage.generation,
                GenerationAfterQ07Lineage.generation,GenerationAfterQ74Lineage.generation))
            require(bundle.request.failedPreUnitStagePredecessor==null)
        if (generation in setOf(GenerationAfterNativeImportLineage.generation,
                GenerationAfterCapacityRefusalLineage.generation,GenerationAfterQ273Lineage.generation,
                GenerationAfterQ583Lineage.generation,GenerationAfterQ9bLineage.generation,
                GenerationAfterQ07Lineage.generation,GenerationAfterQ74Lineage.generation)) {
            GenerationAfterNativeImportLineage.verify(
                requireNotNull(bundle.request.uncertainNativeImportPredecessor),
                requireNotNull(bundle.request.isolatedRootlessProbePredecessor))
            val prior=ManagedPreUnitNoStartTerminal.verify(requireNotNull(bundle.request.failedPreUnitStagePredecessor))
            require(prior.predecessorPreparedNoStartSha256==
                requireNotNull(bundle.request.preparedNoStartPredecessor).sha256 &&
                prior.priorFailedPreparationTerminalSha256==
                requireNotNull(bundle.request.abandonedPreparation).terminal.sha256 &&
                GenerationNormalizedWorklaneImage.requireSelected(bundle.request.managedLanes?.native?.imageArchive)==
                    bundle.request.managedLanes?.native?.imageArchive)
        } else require(bundle.request.uncertainNativeImportPredecessor==null &&
            bundle.request.isolatedRootlessProbePredecessor==null)
        if (generation in setOf(GenerationAfterCapacityRefusalLineage.generation,
                GenerationAfterQ273Lineage.generation,GenerationAfterQ583Lineage.generation,
                GenerationAfterQ9bLineage.generation,GenerationAfterQ07Lineage.generation,
                GenerationAfterQ74Lineage.generation))
            GenerationAfterCapacityRefusalLineage.verify(
                requireNotNull(bundle.request.qc3PreparedNoStartPredecessor),
                requireNotNull(bundle.request.uncertainNativeImportPredecessor),
                requireNotNull(bundle.request.isolatedRootlessProbePredecessor))
        else require(bundle.request.qc3PreparedNoStartPredecessor==null)
        if (generation in setOf(GenerationAfterQ273Lineage.generation,
                GenerationAfterQ583Lineage.generation,GenerationAfterQ9bLineage.generation,
                GenerationAfterQ07Lineage.generation,GenerationAfterQ74Lineage.generation)) {
            GenerationAfterQ273Lineage.verify(requireNotNull(bundle.request.q273UncertainImportPredecessor),
                requireNotNull(bundle.request.qc3PreparedNoStartPredecessor),
                requireNotNull(bundle.request.uncertainNativeImportPredecessor),
                requireNotNull(bundle.request.isolatedRootlessProbePredecessor))
            WorklaneLateBrokerImportProof.verifySelected(requireNotNull(bundle.request.managedLanes).native.worklane)
        } else require(bundle.request.q273UncertainImportPredecessor==null)
        if (generation in setOf(GenerationAfterQ583Lineage.generation,
                GenerationAfterQ9bLineage.generation,GenerationAfterQ07Lineage.generation,
                GenerationAfterQ74Lineage.generation)) {
            GenerationAfterQ583Lineage.verify(requireNotNull(bundle.request.q583PreparedNoStartPredecessor),
                requireNotNull(bundle.request.isolatedFullWorklanePreparePredecessor),
                requireNotNull(bundle.request.q273UncertainImportPredecessor),
                requireNotNull(bundle.request.qc3PreparedNoStartPredecessor),
                requireNotNull(bundle.request.uncertainNativeImportPredecessor),
                requireNotNull(bundle.request.isolatedRootlessProbePredecessor))
            WorklaneLateBrokerImportProof.verifySelected(requireNotNull(bundle.request.managedLanes).native.worklane)
        } else require(bundle.request.q583PreparedNoStartPredecessor==null &&
            bundle.request.isolatedFullWorklanePreparePredecessor==null)
        if (generation in setOf(GenerationAfterQ9bLineage.generation,GenerationAfterQ07Lineage.generation,
                GenerationAfterQ74Lineage.generation))
            GenerationAfterQ9bLineage.verify(requireNotNull(bundle.request.q9bColdPreparedUninstalledPredecessor),
                requireNotNull(bundle.request.q583PreparedNoStartPredecessor),
                requireNotNull(bundle.request.isolatedFullWorklanePreparePredecessor),
                requireNotNull(bundle.request.q273UncertainImportPredecessor),
                requireNotNull(bundle.request.qc3PreparedNoStartPredecessor),
                requireNotNull(bundle.request.uncertainNativeImportPredecessor),
                requireNotNull(bundle.request.isolatedRootlessProbePredecessor))
        else require(bundle.request.q9bColdPreparedUninstalledPredecessor==null)
        if (generation==GenerationAfterQ07Lineage.generation)
            GenerationAfterQ07Lineage.verify(requireNotNull(bundle.request.q07PartialInstalledPredecessor),
                requireNotNull(bundle.request.q9bColdPreparedUninstalledPredecessor),
                requireNotNull(bundle.request.q583PreparedNoStartPredecessor),
                requireNotNull(bundle.request.isolatedFullWorklanePreparePredecessor),
                requireNotNull(bundle.request.q273UncertainImportPredecessor),
                requireNotNull(bundle.request.qc3PreparedNoStartPredecessor),
                requireNotNull(bundle.request.uncertainNativeImportPredecessor),
                requireNotNull(bundle.request.isolatedRootlessProbePredecessor))
        else if(generation!=GenerationAfterQ74Lineage.generation)
            require(bundle.request.q07PartialInstalledPredecessor==null)
        if(generation==GenerationAfterQ74Lineage.generation)
            GenerationAfterQ74Lineage.verify(requireNotNull(bundle.request.q74ImportedInstalledPredecessor),
                requireNotNull(bundle.request.q07PartialInstalledPredecessor),
                requireNotNull(bundle.request.q9bColdPreparedUninstalledPredecessor),
                requireNotNull(bundle.request.q583PreparedNoStartPredecessor),
                requireNotNull(bundle.request.isolatedFullWorklanePreparePredecessor),
                requireNotNull(bundle.request.q273UncertainImportPredecessor),
                requireNotNull(bundle.request.qc3PreparedNoStartPredecessor),
                requireNotNull(bundle.request.uncertainNativeImportPredecessor),
                requireNotNull(bundle.request.isolatedRootlessProbePredecessor))
        else require(bundle.request.q74ImportedInstalledPredecessor==null)
        bundle.request.q07CurrentAfterQ74?.let { pin ->
            GenerationFreshRetainedSuccessorSource.retained(generation,pin)
        }
        if (generation == "q-dd36ebcf43ef") {
            val predecessor=PreparedNoStartTerminal.verify(requireNotNull(bundle.request.preparedNoStartPredecessor))
            require(predecessor.earlierFailedPreparationTerminalSha256 ==
                requireNotNull(bundle.request.abandonedPreparation).terminal.sha256 &&
                bundle.request.forgejoCi?.runnerBinary?.sha256 == predecessor.runnerBinarySha256 &&
                requireNotNull(bundle.request.forgejoCi).runnerBinary.path ==
                    "/mnt/media/p0-v3/ci-runner/bin/forgejo-runner-v3.5.1")
        }
        // Capture, restore, retired capacity and terminal readback MUST all
        // authenticate sealed ownership, including historical V3 bindings.
        // Historical provenance is checked against its original packaged
        // revision, never silently skipped because a newer index exists.
        SiteOwnerships.checkSealed(bundle)
        if (checkLiveInputs) {
            val intent = root.resolve(if (bundle.request.memberPredecessorDisposition != null) GenerationCiMemberPreEffectContinuation.OWNERSHIP else
                if (bundle.request.predecessorDisposition == null) "ownership.intent.json" else GenerationCiPreEffectContinuation.OWNERSHIP)
            require(Files.exists(intent, NOFOLLOW_LINKS) == (bundle.ownership != null)) { "Missing or foreign ownership preparation intent" }
            bundle.ownership?.let { require(data(intent).contentEquals(json.encodeToString(it).toByteArray())) { "Ownership preparation intent changed" } }
        }
        val order = ordered(bundle.request)
        require(bundle.members.map { it.member } == order && bundle.members.all {
            it.spec.name == it.member.name && hash.matches(it.manifestSha256) &&
                PrivateDeployment.expectedFingerprint(it.spec, it.inputHashes) == it.runtimeFingerprint
        }) { "Invalid sealed member definition" }
        val specs = bundle.members.map { it.spec }
        require(specs.all { it.store == bundle.request.store }) { "Generation runtime-store binding differs" }
        require(Math.addExact(reservation(specs,bundle.request), GenerationManagedComponents.memoryReservationMiB(bundle.request)) == bundle.memoryReservationMiB &&
            bundle.request.diskReservationMiB >= specs.sumOf { it.volumes.size.toLong() * 1024 } +
                GenerationManagedComponents.diskReservationMiB(bundle.request) &&
            (!checkLiveInputs || order.map { pin(it).first } == bundle.members)) { "Generation input binding changed" }
        return bundle to specs
    }
    private fun loadPortable(bundle: GenerationBundle, root: Path, expected: String, checkLiveInputs: Boolean): Pair<GenerationBundle, List<PrivateDeploymentSpec>> {
        val selected = requireNotNull(portableInstall)
        val context = selected.context
        require(root == context.generationRoot && bundle.request.portable == context.binding && bundle.ownedUpdate == null &&
            bundle.recoverySourceArchiveSha256 == null && bundle.request.workingBudget == null)
        if (!checkLiveInputs) selected.requireBoundBundle(bundle)
        else if (bundle.recoverySourceKopia == null) selected.requireCompletedPreparation(bundle,expected)
        else selected.requireCompletedPortableImport(bundle,expected)
        val specs = bundle.members.map { pin ->
            require(pin.member.name == pin.spec.name && hash.matches(pin.manifestSha256) &&
                PrivateDeployment.expectedFingerprint(pin.spec,pin.inputHashes,context) == pin.runtimeFingerprint)
            pin.spec
        }
        if (checkLiveInputs) require(ordered(bundle.request).map { pin(it).first } == bundle.members) {
            "Portable original member inputs changed"
        }
        require(Math.addExact(reservation(specs,bundle.request),GenerationManagedComponents.memoryReservationMiB(bundle.request)) ==
            bundle.memoryReservationMiB)
        return bundle to specs
    }

    fun seal(request: GenerationRequest): String = mutating {
        val pins = ordered(request).map(::pin)
        require(request.store == RuntimeStore.LEGACY && pins.all { it.first.spec.store == request.store }) {
            "Canonical store installation requires ownership-bound preparation"
        }
        require(request.diskReservationMiB >= pins.sumOf { it.second.volumes.size.toLong() * 1024 }) { "Disk reservation below per-volume minimum" }
        val bundle = GenerationBundle(request, pins.map { it.first }, reservation(pins.map { it.second },request))
        val root = base.resolve(request.id)
        Files.createDirectory(root, PosixFilePermissions.asFileAttribute(privateDir))
        val text = json.encodeToString(bundle)
        save(root.resolve("bundle.json"), text)
        FileChannel.open(base, READ).use { it.force(true) }
        ReleaseLocks.sha256(text.toByteArray())
    }
    /** Prepares fresh synthetic inputs only. No runtime backend, unseal, provisioning or startup is invoked. */
    fun prepareAssembly(plan: AssemblyPlan): String {
        require(plan.portableContext == null && portableInstall == null)
        return prepareAssembly(plan, null)
    }
    fun prepareOwnedAssembly(plan: AssemblyPlan, contract: SiteOwnership, approvedHosts: Set<String>): String {
        require(plan.portableContext == portableInstall?.context &&
            plan.portableContext?.let { it.generationBase == base && it.memberBase == runtimeBase } != false) {
            "Portable owner cannot enter a different generation registry"
        }
        val binding = SiteOwnerships.bind(plan, contract, approvedHosts) // Before registry locks/directories or credentials.
        if (portableInstall != null) return preparePortableAssembly(plan,binding,portableInstall)
        return if (plan.generation.memberPredecessorDisposition != null) prepareCiMemberPreEffectRemainder(plan,binding)
            else if (plan.generation.predecessorDisposition == null) prepareAssembly(plan, binding)
            else prepareCiPreEffectRemainder(plan, binding)
    }
    /** Distinct read-only reconciliation of the one diagnosed, failed original, under the same
     * RSS/generation exclusion as preparation. It neither acknowledges nor replays that original.
     */
    fun issueCiPreEffectDisposition(generation: String): ActivationInput = mutating {
        require(generation == GenerationCiPreEffectContinuation.GENERATION)
        val root = base.resolve(generation); directory(root); directory(runtimeBase)
        val original = GenerationCiPreEffectContinuation.original(root)
        val summary = json.decodeFromString<AssemblySummary>(data(root.resolve("assembly.intent.json")).decodeToString())
        require(summary.members.isNotEmpty() && summary.members.all { member ->
            !Files.exists(runtimeBase.resolve(member.name), NOFOLLOW_LINKS) &&
                !Files.exists(runtimeBase.resolve("${member.name}.json"), NOFOLLOW_LINKS)
        }) { "Original member input effect may have occurred; no continuation" }
        save(root.resolve(GenerationCiPreEffectContinuation.FILE), json.encodeToString(original))
        GenerationCiPreEffectContinuation.binding(root)
    }
    /** Read-only reconciliation of the second failed preparation, under the original member's
     * namespace lock. The separate disposition binds exact CI/grant outputs and lock-only
     * member state; the original v2 attempt remains failed and is never resumed in place.
     */
    fun issueCiMemberPreEffectDisposition(generation: String): ActivationInput = mutating {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE &&
            generation == GenerationCiPreEffectContinuation.GENERATION)
        val root=base.resolve(generation); directory(root)
        val member="${generation}-v2"
        PrivateDeployment.withOrderedNativeLocks(listOf(member), runtimeBase) {
            val first=GenerationCiPreEffectContinuation.binding(root)
            val observation=GenerationCiMemberPreEffectContinuation.inspect(root,runtimeBase.resolve(member),first,true)
            save(root.resolve(GenerationCiMemberPreEffectContinuation.FILE),json.encodeToString(observation))
            GenerationCiMemberPreEffectContinuation.binding(root)
        }
    }
    /** Third, separate one-use operation: both earlier preparation results stay false.
     * Exact original CI/issuer bytes are adopted, and a lock-only member is admitted
     * under its SAME native namespace lock only after an independent disposition.
     */
    private fun prepareCiMemberPreEffectRemainder(plan: AssemblyPlan, ownership: BoundSiteOwnership): String = mutating {
        val root=base.resolve(plan.generation.id); directory(root); directory(runtimeBase)
        val first=requireNotNull(plan.generation.predecessorDisposition)
        val second=requireNotNull(plan.generation.memberPredecessorDisposition)
        require(plan.summary.request.predecessorDisposition == first &&
            plan.summary.request.memberPredecessorDisposition == second &&
            plan.generation.id == GenerationCiPreEffectContinuation.GENERATION &&
            plan.summary.request.releaseCandidateSha256 == plan.summary.request.quadletControllerSha256 &&
            plan.summary.request.releaseCandidateSha256 != GenerationCiPreEffectContinuation.ORIGINAL_CONTROLLER)
        GenerationCiMemberPreEffectContinuation.verify(root,second,beforeEffects=true)
        val original=json.decodeFromString<AssemblySummary>(data(root.resolve("assembly.intent.json")).decodeToString())
        val revised=original.request.copy(candidateSha256=plan.summary.request.candidateSha256,
            releaseCandidateSha256=plan.summary.request.releaseCandidateSha256,
            quadletControllerSha256=plan.summary.request.quadletControllerSha256,
            rssPlan=plan.summary.request.rssPlan, managedLanes=plan.summary.request.managedLanes,
            predecessorDisposition=first, memberPredecessorDisposition=second,
            workingBudget=plan.summary.request.workingBudget)
        require(revised == plan.summary.request && original.members.size == 1 && plan.specs.size == 1 &&
            plan.recipes.size == 1 && plan.summary.members.single().name == original.members.single().name &&
            plan.generation.forgejoCi == original.request.forgejoCi &&
            plan.generation.rssPlan != null && plan.generation.managedLanes != null &&
            !Files.exists(root.resolve("bundle.json"),NOFOLLOW_LINKS) &&
            !Files.exists(runtimeBase.resolve("${plan.specs.single().name}.json"),NOFOLLOW_LINKS)) {
            "Foreign candidate or member input has already been attempted"
        }
        GenerationCiPreEffectContinuation.unchangedInputs(root,plan.generation.managedLanes)
        val member=ordered(plan.generation).single()
        require(member.name == plan.specs.single().name && member.name == original.members.single().name)
        val encoded=json.encodeToString(plan.summary)
        val assemblyHash=ReleaseLocks.sha256(encoded.toByteArray())
        save(root.resolve(GenerationCiMemberPreEffectContinuation.INTENT),encoded)
        fun failed(error:Exception):Nothing {
            val interrupted=Thread.interrupted() || error is InterruptedException
            try { save(root.resolve(GenerationCiMemberPreEffectContinuation.RESULT),json.encodeToString(
                AssemblyPreparationOutcome(assemblyHash,false,failureType=error.javaClass.name))) }
            finally { if (interrupted) Thread.currentThread().interrupt() }
            throw error
        }
        try {
            save(root.resolve(GenerationCiMemberPreEffectContinuation.OWNERSHIP),json.encodeToString(ownership))
            val expectedSpec=plan.summary.members.single().specSha256
            save(root.resolve("${member.name}.prepare-ci-member-v3.intent.json"),json.encodeToString(
                AssemblyMemberIntent(assemblyHash,member.name,expectedSpec)))
            val adapter=plan.recipes.single()
            val path=adapter.prepareWithRequest?.invoke(plan.inventory,runtimeBase,plan.specs.single(),plan.summary.request)
                ?: adapter.prepareBound?.invoke(plan.inventory,runtimeBase,plan.specs.single())
                ?: adapter.prepare(plan.inventory,runtimeBase,member.name,plan.generation.store)
            require(path == runtimeBase.resolve("${member.name}.json"))
            val (pin,spec)=pin(member)
            require(spec == plan.specs.single() && pin.manifestSha256 == expectedSpec)
            save(root.resolve("${member.name}.prepare-ci-member-v3.result.json"),json.encodeToString(pin))
            val bundle=GenerationBundle(plan.generation,listOf(pin),
                reservation(plan.specs,plan.generation)+GenerationManagedComponents.memoryReservationMiB(plan.generation),
                assemblyHash,ownership=ownership)
            SiteOwnerships.checkSealed(bundle)
            val bundleBytes=json.encodeToString(bundle)
            save(root.resolve("bundle.json"),bundleBytes)
            val hash=ReleaseLocks.sha256(bundleBytes.toByteArray())
            save(root.resolve(GenerationCiMemberPreEffectContinuation.RESULT),json.encodeToString(
                AssemblyPreparationOutcome(assemblyHash,true,hash)))
            hash
        } catch(error:InterruptedException) { failed(error) }
        catch(error:Exception) { failed(error) }
    }
    /** A new intent/result and new candidate, not another call to the failed original operation.
     * Existing managed/RSS bytes are validated/adopted unchanged; only CI and the unattempted
     * member recipe execute. Any attempted remainder is fenced even when its ACK is missing.
     */
    private fun prepareCiPreEffectRemainder(plan: AssemblyPlan, ownership: BoundSiteOwnership): String = mutating {
        val root = base.resolve(plan.generation.id); directory(root); directory(runtimeBase)
        val disposition = requireNotNull(plan.generation.predecessorDisposition)
        require(plan.summary.request.predecessorDisposition == disposition &&
            plan.generation.id == GenerationCiPreEffectContinuation.GENERATION &&
            plan.summary.request.quadletControllerSha256 != GenerationCiPreEffectContinuation.ORIGINAL_CONTROLLER &&
            plan.summary.request.releaseCandidateSha256 == plan.summary.request.quadletControllerSha256)
        GenerationCiPreEffectContinuation.verify(root, disposition, beforeEffects = true)
        val original = json.decodeFromString<AssemblySummary>(data(root.resolve("assembly.intent.json")).decodeToString())
        val updated = original.request.copy(candidateSha256 = plan.summary.request.candidateSha256,
            releaseCandidateSha256 = plan.summary.request.releaseCandidateSha256,
            quadletControllerSha256 = plan.summary.request.quadletControllerSha256,
            rssPlan = plan.summary.request.rssPlan, managedLanes = plan.summary.request.managedLanes,
            predecessorDisposition = disposition, workingBudget = plan.summary.request.workingBudget)
        require(updated == plan.summary.request && original.members.map { it.name } == plan.summary.members.map { it.name } &&
            original.members.size == 1 && plan.recipes.size == 1 && plan.specs.size == 1 &&
            !Files.exists(root.resolve("ci"), NOFOLLOW_LINKS) && !Files.exists(root.resolve("bundle.json"), NOFOLLOW_LINKS) &&
            plan.generation.rssPlan != null && plan.generation.managedLanes != null &&
            plan.generation.forgejoCi == original.request.forgejoCi &&
            plan.generation.diskReservationMiB >= plan.specs.sumOf { it.volumes.size.toLong() * 1024 } +
                GenerationManagedComponents.diskReservationMiB(plan.generation)) { "Candidate changed unrelated original inputs or partial effect is uncertain" }
        GenerationCiPreEffectContinuation.unchangedInputs(root, plan.generation.managedLanes)
        val order = ordered(plan.generation)
        require(order.size == 1 && order.single().name == plan.summary.members.single().name &&
            order.single().name == original.members.single().name &&
            !Files.exists(runtimeBase.resolve(order.single().name), NOFOLLOW_LINKS) &&
            !Files.exists(runtimeBase.resolve("${order.single().name}.json"), NOFOLLOW_LINKS)) {
            "One-member original recipe may have been attempted"
        }
        val text = json.encodeToString(plan.summary)
        val assemblyHash = ReleaseLocks.sha256(text.toByteArray())
        save(root.resolve(GenerationCiPreEffectContinuation.INTENT), text)
        fun failed(error: Exception): Nothing {
            val interrupted = Thread.interrupted() || error is InterruptedException
            try { save(root.resolve(GenerationCiPreEffectContinuation.RESULT), json.encodeToString(
                AssemblyPreparationOutcome(assemblyHash, false, failureType = error.javaClass.name))) }
            finally { if (interrupted) Thread.currentThread().interrupt() }
            throw error
        }
        try {
            save(root.resolve(GenerationCiPreEffectContinuation.OWNERSHIP), json.encodeToString(ownership))
            // No call to managed/RSS materialize or initialize: their exact immutable original
            // outputs have been checked against the new plan above.
            ForgejoCiSourcePlan.prepare(root, requireNotNull(plan.generation.forgejoCi))
            val member = order.single(); val expectedSpec = plan.summary.members.single().specSha256
            save(root.resolve("${member.name}.prepare-ci-pre-effect-v2.intent.json"), json.encodeToString(
                AssemblyMemberIntent(assemblyHash, member.name, expectedSpec)))
            val adapter = plan.recipes.single()
            val path = adapter.prepareWithRequest?.invoke(plan.inventory, runtimeBase, plan.specs.single(), plan.summary.request)
                ?: adapter.prepareBound?.invoke(plan.inventory, runtimeBase, plan.specs.single())
                ?: adapter.prepare(plan.inventory, runtimeBase, member.name, plan.generation.store)
            require(path == runtimeBase.resolve("${member.name}.json")) { "Recipe returned foreign input path" }
            val (pin, spec) = pin(member)
            require(spec == plan.specs.single() && pin.manifestSha256 == expectedSpec) { "Prepared recipe changed" }
            save(root.resolve("${member.name}.prepare-ci-pre-effect-v2.result.json"), json.encodeToString(pin))
            val bundle = GenerationBundle(plan.generation, listOf(pin),
                reservation(plan.specs, plan.generation) + GenerationManagedComponents.memoryReservationMiB(plan.generation),
                assemblyHash, ownership = ownership)
            SiteOwnerships.checkSealed(bundle)
            val encoded = json.encodeToString(bundle)
            save(root.resolve("bundle.json"), encoded)
            val hash = ReleaseLocks.sha256(encoded.toByteArray())
            save(root.resolve(GenerationCiPreEffectContinuation.RESULT), json.encodeToString(
                AssemblyPreparationOutcome(assemblyHash, true, hash)))
            hash
        } catch (error: InterruptedException) { failed(error) }
        catch (error: Exception) { failed(error) }
    }
    private fun preparePortableAssembly(plan: AssemblyPlan, ownership: BoundSiteOwnership,
        selected: PortableOwnedInstall): String = mutating {
        val context = selected.context
        require(context.memberBase == runtimeBase && context.generationBase == base &&
            generationLockHeld.get() && mutationHeld.get())
        directory(runtimeBase)
        val materializers = selected.requireFreshSources(plan,ownership)
        selected.requireCapacity(plan) // complete site-cohort readback before any source or unit intent
        PortableImageInstall.requireInstalled(selected.host,selected.release)
        val spec = plan.specs.single()
        val member = ordered(plan.generation).single()
        val root = context.generationRoot
        Files.createDirectory(root,PosixFilePermissions.asFileAttribute(privateDir))
        FileChannel.open(base,READ).use { it.force(true) }
        val text = json.encodeToString(plan.summary)
        val assemblyHash = ReleaseLocks.sha256(text.toByteArray())
        require(assemblyHash == ownership.contract.assemblySha256)
        save(root.resolve("assembly.intent.json"),text)
        try {
            save(root.resolve("ownership.intent.json"),json.encodeToString(ownership))
            PortableManagedSource.materialize(context,selected.release,requireNotNull(plan.generation.managedLanes))
            require(requireNotNull(plan.generation.rssPlan).portableInert)
            GenerationRssPlan.prepare(root)
            ForgejoCiSourcePlan.preparePortable(context,selected.release,requireNotNull(plan.generation.forgejoCi))
            val expectedSpec = plan.summary.members.single().specSha256
            save(root.resolve("${member.name}.prepare.intent.json"),json.encodeToString(
                AssemblyMemberIntent(assemblyHash,member.name,expectedSpec)))
            val path = CanonicalSharedYamlGraph.preparePortableWithRequest(plan.inventory,context,spec,plan.summary.request,materializers)
            require(path == runtimeBase.resolve("${member.name}.json"))
            val (original, observed) = pin(member)
            require(observed == spec && original.manifestSha256 == expectedSpec) { "Portable materializer changed the planned spec" }
            save(root.resolve("${member.name}.prepare.result.json"),json.encodeToString(original))
            val bundle = GenerationBundle(plan.generation,listOf(original),reservation(listOf(spec),plan.generation) +
                GenerationManagedComponents.memoryReservationMiB(plan.generation),assemblyHash,ownership = ownership)
            selected.requirePreparedSources(bundle)
            val encoded = json.encodeToString(bundle)
            save(root.resolve("bundle.json"),encoded)
            val digest = ReleaseLocks.sha256(encoded.toByteArray())
            save(root.resolve("assembly.result.json"),json.encodeToString(AssemblyPreparationOutcome(assemblyHash,true,digest)))
            digest
        } catch (failure: Exception) {
            val interrupted = Thread.interrupted() || failure is InterruptedException
            try { save(root.resolve("assembly.result.json"),json.encodeToString(
                AssemblyPreparationOutcome(assemblyHash,false,failureType = failure.javaClass.name))) }
            catch (receipt: Exception) { failure.addSuppressed(receipt) }
            finally { if (interrupted) Thread.currentThread().interrupt() }
            throw failure
        }
    }

    private fun prepareAssembly(plan: AssemblyPlan, ownership: BoundSiteOwnership?): String = mutating {
        require(plan.portableContext == null && portableInstall == null)
        // All failed pre-bundle generations must remain fenced before another
        // original r9 preparation. Reobserve terminal absence under the global
        // RSS/generation owner lock plus the old native member lock; never
        // interpret a fresh name as permission to reuse a historical input.
        val principal = plan.generation.baoBootstrapOperation?.principalInfrastructure == true
        if(plan.summary.request.selections.any { it.recipe in CanonicalSharedYamlGraph.pendingAssemblyRecipes }) {
            val known=Files.list(base).use { entries -> entries.filter { candidate ->
                candidate.fileName.toString().matches(id) && candidate.fileName.toString()!=plan.generation.id &&
                    Files.isDirectory(candidate,NOFOLLOW_LINKS)
            }.toList() }
            val failed=known.filter { candidate ->
                val result=candidate.resolve("assembly.result.json")
                Files.isRegularFile(result,NOFOLLOW_LINKS) && !Files.exists(candidate.resolve("bundle.json"),NOFOLLOW_LINKS) &&
                    !json.decodeFromString<AssemblyPreparationOutcome>(data(result).decodeToString(throwOnInvalidSequence=true)).passed
            }.map { it.fileName.toString() }.toSet()
            val prior=known.filter { candidate ->
                (Files.isRegularFile(candidate.resolve(GenerationPreparationTerminalDisposition.NAME),NOFOLLOW_LINKS) ||
                    Files.isRegularFile(candidate.resolve(GenerationPreparationTerminalDisposition.V2_NAME),NOFOLLOW_LINKS) ||
                    Files.isRegularFile(candidate.resolve(GenerationPreparationTerminalDisposition.V3_NAME),NOFOLLOW_LINKS))
            }.map { it.fileName.toString() }.toSet()
            require(failed==prior) { "Unclosed failed original generation; issue an independent terminal disposition first" }
            val lineage=plan.generation.abandonedPreparation
            require((prior.isEmpty() && lineage==null) ||
                (lineage!=null && prior==setOf(lineage.priorGeneration))) {
                "Abandoned original preparation requires explicit terminal history; no renaming around the fence"
            }
            if(lineage!=null) AbandonedPreparationLineages.verifyLive(plan.generation.id,
                requireNotNull(plan.summary.request.quadletControllerSha256),lineage)
        }
        if (principal) {
            val bound = requireNotNull(ownership) { "Principal V2 requires owned preparation" }
            requireNotNull(plan.generation.workingBudget) { "Principal V2 requires an issued working envelope" }
            GenerationWorkingEnvelopeIssuer.verify(plan.generation,plan.specs)
            OwnerRecoveryAgeIdentity.verifyLocal(plan.generation.id)
            prospectiveLiveAdmissionLocked(plan,bound.contract,bound.approvedHosts)
        }
        val order = ordered(plan.generation)
        plan.generation.rssPlan?.let {
            require(ReleaseLocks.sha256(ReleasePrivateFiles.read(Path.of(it.artifactClosure.path))) == it.artifactClosure.sha256) {
                "RSS artifact closure unavailable or changed before preparation"
            }
        }
        require(plan.specs.all { it.store == plan.generation.store } &&
            (plan.generation.store == RuntimeStore.LEGACY || ownership != null)) {
            "Canonical store installation requires matching store bindings and explicit ownership"
        }
        require(order.map { it.name } == plan.specs.map { it.name } && order.size == plan.recipes.size &&
            order == plan.summary.members.map { GenerationMember(it.name, it.dependencies) }) { "Assembly ordering mismatch" }
        require(plan.generation.diskReservationMiB >= plan.specs.sumOf { it.volumes.size.toLong() * 1024 } +
            GenerationManagedComponents.diskReservationMiB(plan.generation)) { "Insufficient controller state reservation" }
        directory(runtimeBase)
        for (member in order) require(!Files.exists(runtimeBase.resolve(member.name), NOFOLLOW_LINKS) &&
            !Files.exists(runtimeBase.resolve("${member.name}.json"), NOFOLLOW_LINKS)) { "Assembly requires fresh input namespaces; no credential regeneration" }
        val root = base.resolve(plan.generation.id)
        if (plan.generation.baoBootstrapOperation != null && plan.generation.managedLanes != null)
            GenerationR9ManagedPlan.requireProspectiveMaterialize(plan.generation.managedLanes,root)
        Files.createDirectory(root, PosixFilePermissions.asFileAttribute(privateDir))
        FileChannel.open(base, READ).use { it.force(true) }
        val text = json.encodeToString(plan.summary)
        val assemblyHash = ReleaseLocks.sha256(text.toByteArray())
        save(root.resolve("assembly.intent.json"), text)
        fun failed(error: Exception): Nothing {
            val interrupted = Thread.interrupted() || error is InterruptedException
            try { save(root.resolve("assembly.result.json"), json.encodeToString(
                AssemblyPreparationOutcome(assemblyHash, false, failureType = error.javaClass.name))) }
            finally { if (interrupted) Thread.currentThread().interrupt() }
            throw error
        }
        try {
            ownership?.let { save(root.resolve("ownership.intent.json"), json.encodeToString(it)) }
            if (plan.generation.baoBootstrapOperation != null && plan.generation.managedLanes != null)
                GenerationR9ManagedPlan.materialize(plan.generation.managedLanes,root)
            plan.generation.rssPlan?.let { GenerationRssPlan.prepare(root) }
            plan.generation.forgejoCi?.let { ForgejoCiSourcePlan.prepare(root, it) }
            val pins = order.indices.map { index ->
                val member = order[index]
                val expectedSpec = plan.summary.members[index].specSha256
                save(root.resolve("${member.name}.prepare.intent.json"), json.encodeToString(
                    AssemblyMemberIntent(assemblyHash, member.name, expectedSpec)))
                val adapter = plan.recipes[index]
                val path = adapter.prepareWithRequest?.invoke(plan.inventory, runtimeBase,
                    plan.specs[index], plan.summary.request)
                    ?: adapter.prepareBound?.invoke(plan.inventory, runtimeBase, plan.specs[index])
                    ?: adapter.prepare(plan.inventory, runtimeBase, member.name, plan.generation.store)
                require(path == runtimeBase.resolve("${member.name}.json")) { "Recipe returned foreign input path" }
                val (actual, spec) = pin(member)
                require(spec == plan.specs[index] && actual.manifestSha256 == expectedSpec) { "Prepared recipe differs from planned definition" }
                save(root.resolve("${member.name}.prepare.result.json"), json.encodeToString(actual))
                actual
            }
            val bundle = GenerationBundle(plan.generation, pins, reservation(plan.specs,plan.generation) +
                GenerationManagedComponents.memoryReservationMiB(plan.generation), assemblyHash, ownership = ownership)
            SiteOwnerships.checkSealed(bundle)
            val encoded = json.encodeToString(bundle)
            save(root.resolve("bundle.json"), encoded)
            val hash = ReleaseLocks.sha256(encoded.toByteArray())
            save(root.resolve("assembly.result.json"), json.encodeToString(AssemblyPreparationOutcome(assemblyHash, true, hash)))
            hash
        } catch (error: InterruptedException) { failed(error) }
        catch (error: Exception) { failed(error) }
    }
    private fun backend(bundle: GenerationBundle) = backend(bundle.members.associate { it.member.name to it.runtimeFingerprint })
    /** Append-only read-only native disposition for a successful owned PREPARE
     * that never entered Quadlet START. This is not a failed preparation or a
     * substitute INSTALL result; a future generation must pin it explicitly. */
    fun terminalizePreparedNoStart(generation: String, expected: String): ActivationInput = mutating {
        require(generation == "q-5712d9335843")
        val (bundle, specs) = load(generation, expected)
        require(specs.size == 1 && bundle.ownership != null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name), runtimeBase) {
            require(load(generation, expected).first == bundle)
            PreparedNoStartTerminal.observe(bundle, expected)
        }
    }
    /** Different from a passed-preparation no-start: this original serve has
     * stage and managed-initial intents, but no result or native unit/CID. */
    fun terminalizeFailedPreUnitServe(generation:String,expected:String):ActivationInput = mutating {
        require(generation=="q-dd36ebcf43ef")
        val (bundle,specs)=load(generation,expected)
        require(specs.size==1 && bundle.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(generation,expected).first==bundle)
            ManagedPreUnitNoStartTerminal.observe(bundle,expected)
        }
    }
    /** Original qc3 owned prepare, one pre-effect capacity refusal. This
     * terminal does not release q4d's image or reconstruct either native ACK. */
    fun terminalizeQc3PreparedNoStart(generation:String,expected:String):ActivationInput = mutating {
        require(generation=="q-c3a7a9e29391")
        val (bundle,specs)=load(generation,expected)
        require(specs.size==1 && bundle.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(generation,expected).first==bundle)
            Qc3PreparedNoStartTerminal.observe(bundle,expected)
        }
    }
    /** Read-only original native import observation under owner/member locks; the
     * unacknowledged PREPARE intent remains terminally fenced. */
    fun terminalizeUncertainManagedImport(generation:String,expected:String):ActivationInput = mutating {
        require(generation=="q-4d3c1cb287e5")
        val (bundle,specs)=load(generation,expected)
        require(specs.size==1 && bundle.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(generation,expected).first==bundle)
            ManagedUncertainImageImportTerminal.observe(bundle,expected)
        }
    }
    /** q273 is NOT pre-native: its old imported image, manifest and home remain
     * physical, while its three original native results remain missing. */
    fun terminalizeQ273UncertainImport(generation:String,expected:String):ActivationInput = mutating {
        require(generation==Q273UncertainManagedImportTerminal.generation)
        val (bundle,specs)=load(generation,expected)
        require(specs.size==1 && bundle.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(generation,expected).first==bundle)
            Q273UncertainManagedImportTerminal.observe(bundle,expected)
        }
    }
    /** q07's original disabled INSTALL copied files but missed its audit result;
     * record the root-read-only actual installed/inactive state, never retry. */
    fun terminalizeQ07PartialInstalled(generation:String,expected:String):ActivationInput = mutating {
        require(generation==Q07PartialInstalledUnitTerminal.generation)
        val (bundle,specs)=load(generation,expected)
        require(specs.size==1 && bundle.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(generation,expected).first==bundle)
            Q07PartialInstalledUnitTerminal.observe(bundle,expected)
        }
    }
    /** Locked, read-only verification before committing ANY distinct receipt. */
    fun checkQ07AfterQ74Reload(generation:String,expected:String):Q07AfterQ74ReloadDisposition = mutating {
        require(generation==Q07PartialInstalledUnitTerminal.generation)
        val (bundle,specs)=try { load(generation,expected,checkLiveInputs=false) }
            catch (failure:Exception) {
                val allowed=setOf("Foreign or inherited live site ownership",
                    "Sealed full-private ownership lost its original selected artifact inventory",
                    "Unverified sealed process ownership","Invalid sealed member definition",
                    "Generation input binding changed","Generation bundle changed",
                    "Managed lane installation requires sealed site ownership")
                val frame=failure.stackTrace.firstOrNull { it.className.startsWith("net.datamancy.platform.") }
                val marker=if (failure.message in allowed) allowed.indexOf(failure.message).toString()
                    else "unclassified:${failure.javaClass.simpleName}:${frame?.fileName?.substringBefore('.') ?: "unknown"}:${frame?.lineNumber ?: 0}"
                throw IllegalStateException("Q07_CHECK_LOAD:$marker",failure)
            }
        require(specs.size==1 && bundle.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(generation,expected,checkLiveInputs=false).first==bundle)
            Q07AfterQ74ReloadReadback.check(bundle)
        }
    }
    /** Acquisition gate independent of a future generation ID or candidate hash.
     * Actual image bytes are built ONLY after this fresh locked readback. */
    fun verifyPersistedQ07CurrentBeforeAcquisition(pin:ActivationInput):Unit = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE &&
            pin==GenerationFreshRetainedSuccessorSource.currentPin)
        val (q07,specs)=load(Q07PartialInstalledUnitTerminal.generation,
            GenerationFreshRetainedSuccessorSource.q07BundleSha256,checkLiveInputs=false)
        require(specs.size==1 && q07.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(q07.request.id,GenerationFreshRetainedSuccessorSource.q07BundleSha256,
                checkLiveInputs=false).first==q07)
            Q07AfterQ74ReloadReadback.verifyLive(q07,pin)
            RuntimeStore.CANONICAL_V2.verifyConfiguration()
            val measured=capacity(RuntimeStore.CANONICAL_V2)
            require(measured.availableMemoryMiB>=16384 && measured.usableDiskMiB>=10240) {
                "Protected read-only acquisition preflight capacity absent"
            }
            RuntimeLockBudget.requireAvailable(measured.availableRuntimeLocks,workers=3)
        }
    }
    /** The installed, content-pinned Platform controller is the ONLY scoped root
     * publisher for one signed Seafile-derived file. The one-use owner intent and
     * returned transport ACK are retained even if root semantic verification fails.
     * No generic sudo command, original chmod, replay or new privileged service.
     */
    private fun reviewedQualificationDerivedCopy(request:QualificationReviewedDerivedCopyRequest):ActivationInput {
        require(request.schemaVersion==1 && request.acquisitionId.matches(Regex("qca-[a-f0-9]{12}")))
        val operation=base.resolve("qualification-client-acquisitions").resolve(request.acquisitionId)
        directory(operation)
        val digest=ReleaseLocks.sha256(request.relativeFile.encodeToByteArray())
        val input=operation.resolve("reviewed-derived-$digest.request.json")
        val intent=operation.resolve("reviewed-derived-$digest.publisher-intent.json")
        val ack=operation.resolve("reviewed-derived-$digest.publisher-ack.json")
        val bytes=json.encodeToString(request).encodeToByteArray()
        require(bytes.size in 1..65536 && !Files.exists(input,NOFOLLOW_LINKS) &&
            !Files.exists(intent,NOFOLLOW_LINKS) && !Files.exists(ack,NOFOLLOW_LINKS))
        // Verification of the currently EXECUTING distribution pins both the root
        // executable and its jar before releasing the existing q07/native lock.
        val jar=Path.of(PinnedBackupController::class.java.protectionDomain.codeSource.location.toURI())
        val controllerSha=jar.parent.parent.fileName.toString()
        PinnedBackupController.verify(controllerSha)
        val publisher=jar.parent.parent.resolve("bin/p0-v3-platform")
        ReleasePrivateFiles.save(input,bytes)
        ReleasePrivateFiles.save(intent,json.encodeToString(listOf(publisher.toString(),
            "release","qualification-client-reviewed-derived-copy",input.toString())).encodeToByteArray())
        val stdout=operation.resolve("reviewed-derived-$digest.publisher-stdout")
        ReleasePrivateFiles.save(stdout,byteArrayOf(10))
        val child=try {
            ProcessBuilder("/usr/bin/sudo","-n","--",publisher.toString(),"release",
                "qualification-client-reviewed-derived-copy",input.toString())
                .redirectOutput(stdout.toFile()).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        } catch(failure:Exception) {
            ReleasePrivateFiles.save(operation.resolve("reviewed-derived-$digest.publisher-transport-failure.json"),
                json.encodeToString(mapOf("kind" to failure.javaClass.simpleName)).encodeToByteArray())
            throw failure
        }
        val finished=try { child.waitFor(300,java.util.concurrent.TimeUnit.SECONDS) }
            catch(failure:InterruptedException) {
                child.destroyForcibly().waitFor()
                Thread.currentThread().interrupt()
                throw failure
            }
        if(!finished) {
            child.destroyForcibly().waitFor()
            throw IllegalStateException("Reviewed root publisher timed out; intent retained, no replay")
        }
        val code=child.exitValue()
        require(Files.isRegularFile(stdout,NOFOLLOW_LINKS) && stdout.toRealPath()==stdout &&
            Files.size(stdout)<=65536)
        val output=Files.readAllBytes(stdout)
        ReleasePrivateFiles.save(ack,reviewedDerivedTransportAck(code,output))
        require(code==0 && output.size in 1..65536) { "Reviewed root publisher did not return complete successful ACK" }
        val returned=json.decodeFromString<ActivationInput>(
            output.decodeToString(throwOnInvalidSequence=true).trimEnd('\n'))
        val expected=operation.resolve("context/assets/qualified-tools/seafile-v9.0.15")
            .resolve(request.relativeFile)
        require(returned.path==expected.toString() && returned.sha256.matches(hash) &&
            Files.isRegularFile(expected,NOFOLLOW_LINKS) && expected.toRealPath()==expected)
        // Acquisition independently re-hashes the copied file and the root-owned
        // per-file ACK against its signed closure map before admitting the context.
        return returned
    }
    /** Owner-acquired official-source bytes, NOT caller-provided prebuilt QClient assets.
     * This is a separate one-use HTTPS effect with root-reviewed source selection;
     * an unreviewed Android licence or missing upstream proof refuses before HTTP. */
    fun acquireQualificationClientOfficialAssets(request:QualificationOfficialAcquisitionRequest):
        QualificationOfficialAcquisitionResult = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE && request.schemaVersion==1)
        val (q07,specs)=load(Q07PartialInstalledUnitTerminal.generation,
            GenerationFreshRetainedSuccessorSource.q07BundleSha256,checkLiveInputs=false)
        require(specs.size==1 && q07.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(q07.request.id,GenerationFreshRetainedSuccessorSource.q07BundleSha256,
                checkLiveInputs=false).first==q07)
            Q07AfterQ74ReloadReadback.verifyLive(q07,GenerationFreshRetainedSuccessorSource.currentPin)
            fun floors() {
                val measured=capacity(RuntimeStore.CANONICAL_V2)
                require(measured.availableMemoryMiB>=16384 && measured.usableDiskMiB>=10240) {
                    "Protected official-source acquisition capacity absent"
                }
                RuntimeLockBudget.requireAvailable(measured.availableRuntimeLocks,workers=3)
            }
            floors()
            val root=base.resolve("qualification-client-acquisitions")
            if(!Files.exists(root,NOFOLLOW_LINKS)) {
                Files.createDirectory(root,PosixFilePermissions.asFileAttribute(privateDir))
                ReleasePrivateFiles.sync(base)
            }
            directory(root)
            QualificationClientOfficialAssetAcquisition.real(::floors,::reviewedQualificationDerivedCopy)
                .acquire(request,root)
        }
    }
    /** A build consumes the completed original acquisition OR the exact independently
     * root-reviewed IMAGE-only derivative. The latter is rechecked against the signed
     * originals and immutable original context before the one-use native build intent.
     */
    private fun verifiedQualificationClientAssetContext(request:QualificationClientBuildRequest) {
        val acquisitions=base.resolve("qualification-client-acquisitions")
        val context=Path.of(request.assetContext)
        val imageOnly=context==QualificationImageOnlyDerivedReview.derived
        val originalContext=if(imageOnly) QualificationImageOnlyDerivedReview.original else context
        require(context.isAbsolute && context.normalize()==context &&
            originalContext.parent?.parent==acquisitions && originalContext.fileName.toString()=="context" &&
            originalContext.parent.fileName.toString().matches(Regex("qca-[a-f0-9]{12}"))) {
            "Build asset context must be a retained official acquisition"
        }
        directory(acquisitions)
        val operation=originalContext.parent
        directory(operation)
        val result=json.decodeFromString<QualificationOfficialAcquisitionResult>(
            ReleasePrivateFiles.read(operation.resolve("acquisition.result.json"),65536)
                .decodeToString(throwOnInvalidSequence=true))
        require(result.schemaVersion==1 && result.id==operation.fileName.toString() &&
            result.selectedSha256.matches(hash) && result.sdkLicenseReviewed &&
            result.materializedContextReady && !result.metadataObservationOnly &&
            result.stagedContextPath==originalContext.toString() && result.artifacts.isNotEmpty() &&
            result.artifacts.values.all(hash::matches)) {
            "Original acquisition did not finish verified context staging"
        }
        val selection=json.decodeFromString<QualificationOfficialSelection>(
            ReleasePrivateFiles.read(operation.resolve("selection.json"))
                .decodeToString(throwOnInvalidSequence=true))
        val originalEvidence=QualificationClientOfficialAssetAcquisition.real(floors={})
        require(ReleaseLocks.sha256(ReleasePrivateFiles.read(operation.resolve("selection.json"),4194304))==
            result.selectedSha256 &&
            QualificationClientOfficialAssetAcquisition.selectionPath(result.selectedSha256).let { reviewed ->
                Files.isRegularFile(reviewed,NOFOLLOW_LINKS) && reviewed.toRealPath()==reviewed &&
                    Files.size(reviewed) in 1..4194304 &&
                    (Files.getAttribute(reviewed,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
                    (Files.getAttribute(reviewed,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                    Files.getPosixFilePermissions(reviewed,NOFOLLOW_LINKS)==
                        PosixFilePermissions.fromString("rw-r--r--") &&
                    ReleaseLocks.sha256(Files.readAllBytes(reviewed))==result.selectedSha256
            } &&
            selection.mode=="VERIFIED_ORIGINALS" && selection.sdkLicenseReviewed &&
            selection.contextFiles.isNotEmpty() &&
            selection.assets.map { it.id }.toSet()==result.artifacts.keys &&
            selection.assets.all { asset ->
                val ack=json.decodeFromString<QualificationOfficialTransferAck>(
                    originalEvidence.originalAckEvidence(
                        operation,asset,result.artifacts.getValue(asset.id))
                        .decodeToString(throwOnInvalidSequence=true))
                ack.id==asset.id && ack.schemaVersion==1 && ack.httpStatus==200 &&
                    ack.bytes==asset.expectedBytes &&
                    (ack.actualSha256==asset.expectedSha256 ||
                        asset.category=="ANDROID_SDK_ARCHIVE" && asset.expectedSha256=="" &&
                        ack.actualSha1==asset.publishedSha1 &&
                        asset.reviewedMetadataSha256 in result.artifacts.values) &&
                    ack.actualSha256==result.artifacts[asset.id] &&
                    Files.isRegularFile(operation.resolve("${asset.id}.original"),NOFOLLOW_LINKS) &&
                    Files.size(operation.resolve("${asset.id}.original"))==asset.expectedBytes
            }) {
            "Retained acquisition selection or transfer ACK changed"
        }
        if(imageOnly) QualificationImageOnlyDerivedReview.verify(context,originalContext,
            (Files.getAttribute(operation,"unix:uid",NOFOLLOW_LINKS) as Number).toLong())
        require(Files.isDirectory(context,NOFOLLOW_LINKS) && context.toRealPath()==context &&
            (request.phase!="BASE" || Path.of(request.context)==context)) {
            "Base build must use the exact reviewed acquired or derived context"
        }
    }
    /** Root-reviewed Debian trixie OCI digest -> actual canonical distribution
     * parent inventory. This is distinct from the separately acquired full JDK archive installed
     * in the QClient. No caller can supply the image ID or inspection bytes; the
     * reviewer binds the resulting inventory SHA before the BASE build attempt.
     * A lost pull/inspect ACK leaves an immutable intent, not replay authority.
     */
    fun acquireQualificationClientJdkParent(request:QualificationClientJdkParentRequest):
        QualificationClientJdkParentResult = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE && request.schemaVersion==1 &&
            request.id.matches(Regex("qcb-jdk-[a-f0-9]{12}")) &&
            request.acquisitionId.matches(Regex("qca-[a-f0-9]{12}")) &&
            request.selectionSha256.matches(hash))
        val (q07,specs)=load(Q07PartialInstalledUnitTerminal.generation,
            GenerationFreshRetainedSuccessorSource.q07BundleSha256,checkLiveInputs=false)
        require(specs.size==1 && q07.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(q07.request.id,GenerationFreshRetainedSuccessorSource.q07BundleSha256,
                checkLiveInputs=false).first==q07)
            Q07AfterQ74ReloadReadback.verifyLive(q07,GenerationFreshRetainedSuccessorSource.currentPin)
            fun floors() {
                val measured=capacity(RuntimeStore.CANONICAL_V2)
                require(measured.availableMemoryMiB>=16384 && measured.usableDiskMiB>=10240) {
                    "Protected canonical Debian-parent acquisition capacity absent"
                }
                RuntimeLockBudget.requireAvailable(measured.availableRuntimeLocks,workers=3)
            }
            floors()
            val original=base.resolve("qualification-client-acquisitions").resolve(request.acquisitionId)
            directory(original)
            val acquisition=json.decodeFromString<QualificationOfficialAcquisitionResult>(
                ReleasePrivateFiles.read(original.resolve("acquisition.result.json"),65536)
                    .decodeToString(throwOnInvalidSequence=true))
            require(acquisition.schemaVersion==1 && acquisition.id==request.acquisitionId &&
                acquisition.selectedSha256==request.selectionSha256 &&
                acquisition.materializedContextReady && acquisition.sdkLicenseReviewed &&
                !acquisition.metadataObservationOnly &&
                acquisition.stagedContextPath==original.resolve("context").toString())
            val selectionBytes=ReleasePrivateFiles.read(original.resolve("selection.json"),4194304)
            val reviewed=QualificationClientOfficialAssetAcquisition.selectionPath(request.selectionSha256)
            require(ReleaseLocks.sha256(selectionBytes)==request.selectionSha256 &&
                Files.isRegularFile(reviewed,NOFOLLOW_LINKS) && reviewed.toRealPath()==reviewed &&
                Files.size(reviewed) in 1..4194304 &&
                (Files.getAttribute(reviewed,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
                (Files.getAttribute(reviewed,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                Files.getPosixFilePermissions(reviewed,NOFOLLOW_LINKS)==
                    PosixFilePermissions.fromString("rw-r--r--") &&
                Files.readAllBytes(reviewed).contentEquals(selectionBytes))
            val selection=json.decodeFromString<QualificationOfficialSelection>(
                selectionBytes.decodeToString(throwOnInvalidSequence=true))
            require(selection.schemaVersion==1 && selection.mode=="VERIFIED_ORIGINALS" &&
                selection.sdkLicenseReviewed &&
                selection.jdkParentPinnedImage.matches(Regex(
                    "docker\\.io/library/debian@sha256:[a-f0-9]{64}")) &&
                selection.jdkParentReference=="docker.io/library/debian:trixie")
            val root=base.resolve("qualification-client-builds")
            if(!Files.exists(root,NOFOLLOW_LINKS)) {
                Files.createDirectory(root,PosixFilePermissions.asFileAttribute(privateDir))
                ReleasePrivateFiles.sync(base)
            }
            directory(root)
            val operation=root.resolve(request.id)
            require(!Files.exists(operation,NOFOLLOW_LINKS))
            Files.createDirectory(operation,PosixFilePermissions.asFileAttribute(privateDir))
            ReleasePrivateFiles.sync(root)
            directory(operation)
            ReleasePrivateFiles.save(operation.resolve("request.json"),json.encodeToString(request).encodeToByteArray())
            val executor=QualificationClientBuildExecution(
                PrivateRootfulCommands(900,RuntimeStore.CANONICAL_V2),::floors)
            val pulled=executor.command(operation,"parent-pull",listOf("pull","--platform=linux/amd64",
                selection.jdkParentPinnedImage))
            check(pulled.exitCode==0) { "Reviewed Debian OCI parent digest pull failed; no replay" }
            val inspected=executor.command(operation,"parent-inspect",listOf("image","inspect",
                selection.jdkParentPinnedImage))
            check(inspected.exitCode==0 && inspected.output.toByteArray().size in 1..65536)
            val native=json.parseToJsonElement(inspected.output).jsonArray.single().jsonObject
            val imageId=native.getValue("Id").jsonPrimitive.content.removePrefix("sha256:")
            val digest=selection.jdkParentPinnedImage.substringAfter('@')
            val repoDigests=native.getValue("RepoDigests").jsonArray.map { it.jsonPrimitive.content }
            require(imageId.matches(hash) && digest.matches(Regex("sha256:[a-f0-9]{64}")) &&
                native.getValue("Digest").jsonPrimitive.content==digest &&
                native.getValue("Os").jsonPrimitive.content=="linux" &&
                native.getValue("Architecture").jsonPrimitive.content=="amd64" &&
                selection.jdkParentPinnedImage in repoDigests)
            val inventory=AcquiredInventory(1,"acquired",listOf(AcquiredImage(
                "qualification-client-debian-parent","ROOT_REVIEWED_OFFICIAL_OCI_PARENT",
                selection.jdkParentReference,selection.jdkParentPinnedImage,imageId,repoDigests,
                digest,"amd64","linux")))
            val inventoryPath=operation.resolve("inventory.json")
            ReleasePrivateFiles.save(inventoryPath,json.encodeToString(inventory).encodeToByteArray())
            val inspectPath=operation.resolve("parent-inspect.stdout")
            val inventoryBytes=ReleasePrivateFiles.read(inventoryPath,65536)
            val inspectBytes=ReleasePrivateFiles.read(inspectPath,65536)
            require(inspectBytes.contentEquals(inspected.output.encodeToByteArray()))
            val result=QualificationClientJdkParentResult(id=request.id,
                acquisitionId=request.acquisitionId,imageId=imageId,selectedManifestDigest=digest,
                inventory=ActivationInput(inventoryPath.toString(),ReleaseLocks.sha256(inventoryBytes)),
                inspect=ActivationInput(inspectPath.toString(),ReleaseLocks.sha256(inspectBytes)))
            ReleasePrivateFiles.save(operation.resolve("verification.result.json"),
                json.encodeToString(result).encodeToByteArray())
            result
        }
    }
    /** IMAGE review inputs are produced from an already verified BASE image and
     * one fresh canonical-store observation, before independent root review.
     * Apps owns the exact native/OCI producer and one-use ACK; this owner supplies
     * the existing q07 and capacity lease, never caller-authored inventory bytes.
     */
    fun prepareQualificationClientImageReviewInputs(baseBuildId:String):
        QualificationClientPreparedBaseInputs = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE &&
            baseBuildId.matches(Regex("qcb-base-[a-f0-9]{12}")))
        val (q07,specs)=load(Q07PartialInstalledUnitTerminal.generation,
            GenerationFreshRetainedSuccessorSource.q07BundleSha256,checkLiveInputs=false)
        require(specs.size==1 && q07.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(q07.request.id,GenerationFreshRetainedSuccessorSource.q07BundleSha256,
                checkLiveInputs=false).first==q07)
            Q07AfterQ74ReloadReadback.verifyLive(q07,GenerationFreshRetainedSuccessorSource.currentPin)
            fun floors() {
                val measured=capacity(RuntimeStore.CANONICAL_V2)
                require(measured.availableMemoryMiB>=16384 && measured.usableDiskMiB>=10240)
                RuntimeLockBudget.requireAvailable(measured.availableRuntimeLocks,workers=3)
            }
            floors()
            val root=base.resolve("qualification-client-builds")
            directory(root)
            val operation=root.resolve(baseBuildId)
            directory(operation)
            val original=json.decodeFromString<QualificationClientBuildRequest>(
                ReleasePrivateFiles.read(operation.resolve("request.json"),65536)
                    .decodeToString(throwOnInvalidSequence=true))
            require(original.phase=="BASE" && original.buildId==baseBuildId &&
                original.context==original.assetContext)
            verifiedQualificationClientAssetContext(original)
            QualificationClientBuildExecution(PrivateRootfulCommands(900,RuntimeStore.CANONICAL_V2),
                ::floors).prepareImageInputs(baseBuildId,root)
        }
    }
    /** Only the actual retained final native/OCI readback can produce a candidate
     * image inventory. The existing build operation holds the immutable result and
     * OCI export; no caller-provided reference, digest or image ID is accepted.
     * This source-only handoff is also callable after an interrupted return from a
     * verified build, without repeating its native command.
     */
    private fun qualifiedClientFinalInventory(buildId:String):QualificationClientFinalInventoryResult {
        require(buildId.matches(Regex("qcb-[a-f0-9]{12}")))
        val operation=base.resolve("qualification-client-builds").resolve(buildId)
        directory(operation)
        val request=json.decodeFromString<QualificationClientBuildRequest>(
            ReleasePrivateFiles.read(operation.resolve("request.json"),65536)
                .decodeToString(throwOnInvalidSequence=true))
        require(request.phase=="IMAGE" && request.buildId==buildId &&
            request.inputInventory!=null && request.inputInspect!=null &&
            request.baseBuildId?.matches(Regex("qcb-base-[a-f0-9]{12}"))==true &&
            Path.of(request.context)==operation.resolve("context"))
        val baseOperation=base.resolve("qualification-client-builds").resolve(request.baseBuildId)
        directory(baseOperation)
        val prepared=json.decodeFromString<QualificationClientPreparedBaseInputs>(
            ReleasePrivateFiles.read(baseOperation.resolve("image-parent-prepared.json"),65536)
                .decodeToString(throwOnInvalidSequence=true))
        require(prepared.schemaVersion==1 && prepared.baseBuildId==request.baseBuildId &&
            prepared.inventory==request.inputInventory && prepared.inspect==request.inputInspect &&
            prepared.inventory.path==baseOperation.resolve("image-parent-inventory.json").toString() &&
            prepared.inspect.path==baseOperation.resolve("image-parent-inspect.stdout").toString())
        verifiedQualificationClientAssetContext(request)
        val resultPath=operation.resolve("verification.result.json")
        val resultBytes=ReleasePrivateFiles.read(resultPath,65536)
        val result=json.decodeFromString<QualificationClientBuildResult>(
            resultBytes.decodeToString(throwOnInvalidSequence=true))
        require(result.phase=="IMAGE" && result.buildId==buildId &&
            result.localImage=="sha256:${result.imageId}")
        val native=ImageStaging.localQualificationInventory(result)
        val lineage=ImageStaging.verifiedLocalQualificationImage(native.images.single())
        val inventoryBytes=json.encodeToString(native).encodeToByteArray()
        val destination=operation.resolve("final-inventory.json")
        if(Files.exists(destination,NOFOLLOW_LINKS))
            require(ReleasePrivateFiles.read(destination,65536).contentEquals(inventoryBytes))
        else ReleasePrivateFiles.save(destination,inventoryBytes)
        return QualificationClientFinalInventoryResult(buildId=buildId,
            acquisitionResult=lineage.acquisition,
            buildResult=ActivationInput(resultPath.toString(),ReleaseLocks.sha256(resultBytes)),
            inventory=ActivationInput(destination.toString(),ReleaseLocks.sha256(inventoryBytes)))
    }
    fun qualificationClientFinalInventory(buildId:String):QualificationClientFinalInventoryResult = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE)
        val (q07,specs)=load(Q07PartialInstalledUnitTerminal.generation,
            GenerationFreshRetainedSuccessorSource.q07BundleSha256,checkLiveInputs=false)
        require(specs.size==1 && q07.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(q07.request.id,GenerationFreshRetainedSuccessorSource.q07BundleSha256,
                checkLiveInputs=false).first==q07)
            Q07AfterQ74ReloadReadback.verifyLive(q07,GenerationFreshRetainedSuccessorSource.currentPin)
            qualifiedClientFinalInventory(buildId)
        }
    }
    /** Separately authorized, fixed-image engineering only. No qualification input, candidate,
     * service or case controller is created/reopened by this operation. */
    fun qualificationClientOfflineDiagnostic(id: String, mode: String): JsonObject = mutating {
        val owner = UnixSystem()
        require(base == BASE && runtimeBase == PrivateDeployment.BASE && owner.uid == 1000L && owner.gid == 1000L)
        val diagnostic = QualificationClientOfflineDiagnostic.Companion
        diagnostic.admit(id, mode, java.time.Instant.now())
        val (q07, specs) = load(Q07PartialInstalledUnitTerminal.generation,
            GenerationFreshRetainedSuccessorSource.q07BundleSha256, checkLiveInputs = false)
        require(specs.size == 1 && q07.ownership != null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name), runtimeBase) {
            require(load(q07.request.id, GenerationFreshRetainedSuccessorSource.q07BundleSha256,
                checkLiveInputs = false).first == q07)
            Q07AfterQ74ReloadReadback.verifyLive(q07, GenerationFreshRetainedSuccessorSource.currentPin)
            fun floors(): GenerationCapacity {
                diagnostic.admit(id, mode, java.time.Instant.now())
                val measured = capacity(RuntimeStore.CANONICAL_V2)
                require(measured.availableMemoryMiB >= 16384 + diagnostic.RAM_MIB &&
                    measured.usableDiskMiB >= 10240 + diagnostic.DISK_MIB) { "Offline diagnostic headroom unavailable" }
                RuntimeLockBudget.requireAvailable(measured.availableRuntimeLocks, workers = 2)
                return measured
            }
            floors()
            val operation = base.resolve("qualification-client-builds").resolve(diagnostic.BUILD)
            val inventoryPath = operation.resolve("final-inventory.json")
            val raw = ReleasePrivateFiles.read(inventoryPath, 65536)
            require(ReleaseLocks.sha256(raw) == diagnostic.INVENTORY)
            val result = qualifiedClientFinalInventory(diagnostic.BUILD)
            require(result.inventory == ActivationInput(inventoryPath.toString(), diagnostic.INVENTORY) &&
                result.buildResult.sha256 == diagnostic.BUILD_RESULT)
            val image = json.decodeFromString<AcquiredInventory>(raw.decodeToString(throwOnInvalidSequence = true)).images.single()
            val request = json.decodeFromString<QualificationClientBuildRequest>(
                ReleasePrivateFiles.read(operation.resolve("request.json"), 65536).decodeToString(throwOnInvalidSequence = true))
            val group = diagnostic.deviceGroup()
            require(owner.groups.contains(group.toLong())) { "Original owner lacks the scoped KVM device group" }
            val network = Files.readSymbolicLink(Path.of("/proc/self/ns/net")).toString()
            val root = base.resolve("qualification-client-offline-diagnostics")
            if (!Files.exists(root, NOFOLLOW_LINKS)) diagnostic.folder(base, root.fileName.toString())
            val transport = PrivateRootfulCommands(575, RuntimeStore.CANONICAL_V2)
            QualificationClientOfflineDiagnostic(transport::runWithRetainedStderr, ::floors, network, group)
                .run(root, id, mode, image, request.toolPins)
        }
    }
    /** Effectful image build is ONE use only. RSS/generation/q07 native cohort stays held
     * from fresh persisted CURRENT verification through the final native command and
     * semantic readback. No old disposition is a build ACK; no missing source is invented. */
    fun buildQualificationClient(request:QualificationClientBuildRequest):QualificationClientBuildResult = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE &&
            request.schemaVersion==1 && request.phase in setOf("BASE","IMAGE"))
        val (q07,specs)=load(Q07PartialInstalledUnitTerminal.generation,
            GenerationFreshRetainedSuccessorSource.q07BundleSha256,checkLiveInputs=false)
        require(specs.size==1 && q07.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(q07.request.id,GenerationFreshRetainedSuccessorSource.q07BundleSha256,
                checkLiveInputs=false).first==q07)
            Q07AfterQ74ReloadReadback.verifyLive(q07,GenerationFreshRetainedSuccessorSource.currentPin)
            verifiedQualificationClientAssetContext(request)
            val root=base.resolve("qualification-client-builds")
            if(request.phase=="IMAGE") {
                require(request.baseBuildId?.matches(Regex("qcb-base-[a-f0-9]{12}"))==true &&
                    request.inputInventory!=null && request.inputInspect!=null &&
                    Path.of(request.context)==root.resolve(request.buildId).resolve("context"))
                val baseOperation=root.resolve(request.baseBuildId)
                directory(baseOperation)
                val original=json.decodeFromString<QualificationClientBuildRequest>(
                    ReleasePrivateFiles.read(baseOperation.resolve("request.json"),65536)
                        .decodeToString(throwOnInvalidSequence=true))
                val prepared=json.decodeFromString<QualificationClientPreparedBaseInputs>(
                    ReleasePrivateFiles.read(baseOperation.resolve("image-parent-prepared.json"),65536)
                        .decodeToString(throwOnInvalidSequence=true))
                require(original.phase=="BASE" && original.buildId==request.baseBuildId &&
                    original.assetContext==request.assetContext &&
                    original.context==request.assetContext &&
                    prepared.schemaVersion==1 && prepared.baseBuildId==request.baseBuildId &&
                    prepared.inventory==request.inputInventory && prepared.inspect==request.inputInspect &&
                    prepared.inventory.path==baseOperation.resolve("image-parent-inventory.json").toString() &&
                    prepared.inspect.path==baseOperation.resolve("image-parent-inspect.stdout").toString())
                verifiedQualificationClientAssetContext(original)
            } else {
                require(request.baseBuildId==null && request.inputInventory!=null &&
                    request.inputInspect!=null)
                val inputInventory=requireNotNull(request.inputInventory)
                val inputInspect=requireNotNull(request.inputInspect)
                val parent=requireNotNull(Path.of(inputInventory.path).parent)
                require(parent.parent==root &&
                    parent.fileName.toString().matches(Regex("qcb-jdk-[a-f0-9]{12}")) &&
                    inputInventory.path==parent.resolve("inventory.json").toString() &&
                    inputInspect.path==parent.resolve("parent-inspect.stdout").toString())
                directory(parent)
                val issued=json.decodeFromString<QualificationClientJdkParentResult>(
                    ReleasePrivateFiles.read(parent.resolve("verification.result.json"),65536)
                        .decodeToString(throwOnInvalidSequence=true))
                val parentRequest=json.decodeFromString<QualificationClientJdkParentRequest>(
                    ReleasePrivateFiles.read(parent.resolve("request.json"),65536)
                        .decodeToString(throwOnInvalidSequence=true))
                val originalOperation=base.resolve("qualification-client-acquisitions")
                    .resolve(parentRequest.acquisitionId)
                val acquisition=json.decodeFromString<QualificationOfficialAcquisitionResult>(
                    ReleasePrivateFiles.read(originalOperation.resolve("acquisition.result.json"),65536)
                        .decodeToString(throwOnInvalidSequence=true))
                val selectionBytes=ReleasePrivateFiles.read(originalOperation.resolve("selection.json"),4194304)
                val selection=json.decodeFromString<QualificationOfficialSelection>(
                    selectionBytes.decodeToString(throwOnInvalidSequence=true))
                val nativeInventory=json.decodeFromString<AcquiredInventory>(
                    ReleasePrivateFiles.read(parent.resolve("inventory.json"),65536)
                        .decodeToString(throwOnInvalidSequence=true))
                require(issued.id==parent.fileName.toString() && issued.id==parentRequest.id &&
                    issued.acquisitionId==parentRequest.acquisitionId &&
                    issued.inventory==inputInventory && issued.inspect==inputInspect &&
                    issued.inventory.sha256==ReleaseLocks.sha256(
                        ReleasePrivateFiles.read(parent.resolve("inventory.json"),65536)) &&
                    issued.inspect.sha256==ReleaseLocks.sha256(
                        ReleasePrivateFiles.read(parent.resolve("parent-inspect.stdout"),65536)) &&
                    acquisition.id==parentRequest.acquisitionId &&
                    acquisition.selectedSha256==parentRequest.selectionSha256 &&
                    acquisition.materializedContextReady && !acquisition.metadataObservationOnly &&
                    ReleaseLocks.sha256(selectionBytes)==parentRequest.selectionSha256 &&
                    selection.jdkParentPinnedImage==nativeInventory.images.single().pinnedImage &&
                    selection.jdkParentReference==nativeInventory.images.single().reference &&
                    issued.imageId==nativeInventory.images.single().imageId &&
                    issued.selectedManifestDigest==nativeInventory.images.single().selectedManifestDigest &&
                    request.assetContext in setOf(originalOperation.resolve("context").toString(),
                        QualificationImageOnlyDerivedReview.derived.toString()))
            }
            val measured=capacity(RuntimeStore.CANONICAL_V2)
            require(measured.availableMemoryMiB>=16384 && measured.usableDiskMiB>=10240) {
                "Protected canonical build capacity absent"
            }
            RuntimeLockBudget.requireAvailable(measured.availableRuntimeLocks,workers=3)
            if(!Files.exists(root,NOFOLLOW_LINKS)) {
                Files.createDirectory(root,PosixFilePermissions.asFileAttribute(privateDir))
                ReleasePrivateFiles.sync(base)
            }
            directory(root)
            val built=QualificationClientBuildExecution(PrivateRootfulCommands(900,RuntimeStore.CANONICAL_V2), {
                val now=capacity(RuntimeStore.CANONICAL_V2)
                require(now.availableMemoryMiB>=16384 && now.usableDiskMiB>=10240) {
                    "Protected canonical build floor changed"
                }
                RuntimeLockBudget.requireAvailable(now.availableRuntimeLocks,workers=3)
            }).execute(request,root)
            if(request.phase=="IMAGE") qualifiedClientFinalInventory(request.buildId)
            built
        }
    }
    /** Fresh-source gate BEFORE any new issuer, envelope or artifact acquisition.
     * Native cohort + RSS/generation locks cover all 134 fresh translations; this
     * is observation only and never reloads or repairs an old uncertain attempt. */
    fun verifyFreshSuccessorBeforeSource(generation:String,pin:ActivationInput):Unit = mutating {
        verifyFreshSuccessorBeforeSourceLocked(generation,pin)
    }
    private fun verifyFreshSuccessorBeforeSourceLocked(generation:String,pin:ActivationInput) {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE)
        GenerationFreshRetainedSuccessorSource.prospective(generation,pin)
        val (q07,specs)=load(Q07PartialInstalledUnitTerminal.generation,
            GenerationFreshRetainedSuccessorSource.q07BundleSha256,checkLiveInputs=false)
        require(specs.size==1 && q07.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(q07.request.id,GenerationFreshRetainedSuccessorSource.q07BundleSha256,
                checkLiveInputs=false).first==q07)
            GenerationFreshRetainedSuccessorSource.verifyLive(generation,pin,q07)
        }
    }
    /** Source operations are distinct from prepare or stage. Both require the
     * original owner envelope and an independent current retained readback. */
    fun selectPrincipalV2Source(plan: AssemblyPlan, contract: SiteOwnership, approvedHosts: Set<String>,
        issueRecipient: Boolean): ActivationInput = mutating {
        val request = plan.summary.request
        require(request.selections.single().recipe == CanonicalSharedYamlGraph.PRINCIPAL_BAO_ASSEMBLY_RECIPE &&
            plan.generation.baoBootstrapOperation?.principalInfrastructure == true)
        SiteOwnerships.bind(plan,contract,approvedHosts)
        verifyFreshSuccessorBeforeSourceLocked(request.id,requireNotNull(request.q07CurrentAfterQ74))
        val spec = plan.specs.single()
        val controller = requireNotNull(request.quadletControllerSha256)
        require(spec.fragmentBinding?.controllerSha256 == controller)
        PinnedBackupController.verifyDistribution(Path.of("/mnt/media/p0-v3/runtime-supervision/releases",controller),
            controller,"p0-v3-platform")
        GenerationPreparationTerminalDisposition.requireClosedForNewSource(request.id)
        if (issueRecipient) {
            requireNotNull(plan.generation.workingBudget)
            GenerationWorkingEnvelopeIssuer.verify(plan.generation,plan.specs)
            prospectiveLiveAdmissionLocked(plan,contract,approvedHosts)
            OwnerRecoveryAgeIdentity.issueFreshV3(request.id)
        } else GenerationR9ImageStore.observePrincipal(request.id,spec,request.inventorySha256)
    }
    /** One immutable PRE-BEGIN definition preimage from the actual pinned
     * acceptance producer; this never runs a case or creates qualification. */
    fun stageQualificationDefinitionPreimage(products:Path,manifest:Path,
        acceptanceControllerSha256:String):ActivationInput = mutating {
        require(base==BASE && runtimeBase==PrivateDeployment.BASE &&
            hash.matches(acceptanceControllerSha256) && products.isAbsolute && manifest.isAbsolute)
        val controller=Path.of("/mnt/media/p0-v3/runtime-supervision/acceptance-releases")
            .resolve(acceptanceControllerSha256)
        PinnedBackupController.verifyDistribution(controller,acceptanceControllerSha256,"p0-v3-acceptance")
        val anchor=Path.of("/mnt/media/p0-v3/release-bootstrap-anchors/qualification-definition")
        val command=LocalAcceptanceControllerProcess()
        ReleasePrivateFiles.locked(anchor.parent) {
            if(!Files.exists(anchor,NOFOLLOW_LINKS)) {
                Files.createDirectory(anchor,PosixFilePermissions.asFileAttribute(privateDir))
                ReleasePrivateFiles.sync(anchor.parent)
            }
            ReleasePrivateFiles.directory(anchor)
            val producer=command.run(listOf(controller.resolve("bin/p0-v3-acceptance").toString(),
                "definition-preimage",products.toString(),manifest.toString()),anchor)
            require(producer.exitCode==0 && producer.output.toByteArray(Charsets.UTF_8).size in 1..4194304)
            val bytes=producer.output.toByteArray(Charsets.UTF_8)
            val objectValue=json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence=true)).jsonObject
            require(objectValue.keys.toList()==listOf("inventorySha256","manifestSha256",
                "runnerHashes","requirementsSha256") && bytes.last()!='\n'.code.toByte())
            val sha=ReleaseLocks.sha256(bytes)
            val preflight=command.run(listOf(controller.resolve("bin/p0-v3-acceptance").toString(),
                "definition-preflight",products.toString(),manifest.toString()),anchor)
            require(preflight.exitCode in setOf(0,1))
            val report=json.parseToJsonElement(preflight.output).jsonObject
            require(report.getValue("definitionSha256")==JsonPrimitive(sha) &&
                report.getValue("qualificationEvidenceProduced")==JsonPrimitive(false) &&
                report.getValue("coverageGapCount").jsonPrimitive.int==
                    report.getValue("coverageGaps").jsonArray.size &&
                (preflight.exitCode==0)==report.getValue("coverageGaps").jsonArray.isEmpty()) {
                "Pinned preflight and exact source preimage disagree"
            }
            val folder=anchor.resolve(sha)
            require(!Files.exists(folder,NOFOLLOW_LINKS)) { "Definition preimage already staged; do not replay" }
            Files.createDirectory(folder,PosixFilePermissions.asFileAttribute(privateDir))
            ReleasePrivateFiles.sync(anchor)
            val file=folder.resolve("preflight-definition-v2.json")
            ReleasePrivateFiles.save(file,bytes)
            ActivationInput(file.toString(),sha)
        }
    }
    /** A distinct CURRENT q07 reconciliation after q74 reload, not a replacement
     * for either old result. The owner and native locks cover all 134 inspections. */
    fun reconcileQ07AfterQ74Reload(generation:String,expected:String):ActivationInput = mutating {
        require(generation==Q07PartialInstalledUnitTerminal.generation)
        val (bundle,specs)=load(generation,expected,checkLiveInputs=false)
        require(specs.size==1 && bundle.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(generation,expected,checkLiveInputs=false).first==bundle)
            Q07AfterQ74ReloadReadback.observe(bundle)
        }
    }
    /** q74 imported its image after one successful disabled unit installation,
     * but has no original stage/managed/Worklane PREPARE result. Never replay. */
    fun terminalizeQ74ImportedInstalled(generation:String,expected:String):ActivationInput = mutating {
        require(generation==Q74ImportedImageInstalledUnitTerminal.generation)
        val (bundle,specs)=load(generation,expected)
        require(specs.size==1 && bundle.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(generation,expected).first==bundle)
            Q74ImportedImageInstalledUnitTerminal.observe(bundle,expected)
        }
    }
    /** q9b completed three original PREPAREs, but no unit installation or
     * application stage. Retain its entire imported graph and original results. */
    fun terminalizeQ9bColdPreparedUninstalled(generation:String,expected:String):ActivationInput = mutating {
        require(generation==Q9bColdPreparedUninstalledTerminal.generation)
        val (bundle,specs)=load(generation,expected)
        require(specs.size==1 && bundle.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(generation,expected).first==bundle)
            Q9bColdPreparedUninstalledTerminal.observe(bundle,expected)
        }
    }
    /** q583 prepared inputs remain frozen; no original serve or import was tried.
     * A predicted semantic refusal is NOT an uncertain native effect. */
    fun terminalizeQ583PreparedNoStart(generation:String,expected:String):ActivationInput = mutating {
        require(generation==Q583PreparedNoStartTerminal.generation)
        val (bundle,specs)=load(generation,expected)
        require(specs.size==1 && bundle.ownership!=null)
        PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
            require(load(generation,expected).first==bundle)
            Q583PreparedNoStartTerminal.observe(bundle,expected)
        }
    }
    fun inspect(generation: String, expected: String): GenerationInspection = locked {
        val (bundle, specs) = load(generation, expected)
        val runtime = backend(bundle)
        GenerationInspection(generation, expected, bundle.memoryReservationMiB, specs.map { runtime.audit(it, false) })
    }
    /** Read-only actual installed Quadlet audit. This is neither admission nor a StartUnit
     * authorization. Re-load protected inputs *after* acquiring the same native member lock
     * used by preparations, so observations cannot straddle input replacement.
     */
    fun auditInstalledQuadlet(generation: String, expected: String, member: String, process: String): String = RecoveryDeadline.within { locked {
        require(member.matches(Regex("q-[a-f0-9]{12}-[a-z][a-z0-9-]{0,39}")))
        val preliminary = load(generation, expected).first
        require(preliminary.members.any { it.member.name == member &&
            it.spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2 }) { "No bound Quadlet member" }
        PrivateDeployment.withOrderedNativeLocks(listOf(member), runtimeBase) {
            val (bundle, specs) = load(generation, expected)
            require(bundle.members.singleOrNull { it.member.name == member }?.spec?.executionBackend ==
                RuntimeExecutionBackend.QUADLET_V2) { "No bound Quadlet member" }
            val spec = specs.single { it.name == member }
            val selected = spec.processes.single { it.id == process }
            RuntimeQuadletInstalledAudit().audit(spec, selected)
        }
    } }
    /** Failed original systemd stage with no native launch: terminal observation only.
     * A retained intent/ACK is never turned into a new launch capability.
     */
    fun reconcileQuadletStage(generation: String, expected: String): QuadletStageTerminalObservation =
        RecoveryDeadline.within { locked {
            // Terminal-only readback must remain possible after a new packaged
            // manifest supersedes the failed generation. Never recompile it
            // against today's recipe or require its old runtime credentials.
            val (bundle, specs) = load(generation, expected, checkLiveInputs = false)
            require(bundle.members.size == 1 && specs.singleOrNull()?.executionBackend == RuntimeExecutionBackend.QUADLET_V2)
            val spec = specs.single()
            PrivateDeployment.withOrderedNativeLocks(listOf(spec.name), runtimeBase) {
                require(load(generation, expected, checkLiveInputs = false).first == bundle)
                RuntimeQuadletStageReconcile(base, runtimeBase).terminal(generation, expected, spec)
            }
        } }
    /** Read-only revalidation of a FAILED original stage. Checks original sealed
     * site ownership, archived resource pins, missing ACKs, fence, native labels,
     * exact retained CIDs and quiescence under the member lock. It saves nothing. */
    fun auditFailedQuadletStageTerminal(generation: String, expected: String): QuadletStageTerminalObservation =
        RecoveryDeadline.within { locked {
            val (bundle, specs) = load(generation, expected, checkLiveInputs = false)
            require(bundle.members.size == 1 && specs.size == 1 &&
                specs.single().executionBackend == RuntimeExecutionBackend.QUADLET_V2 &&
                bundle.request.store == RuntimeStore.CANONICAL_V2)
            val pin = bundle.members.single()
            val root = base.resolve(generation)
            PrivateDeployment.withOrderedNativeLocks(listOf(pin.spec.name), runtimeBase) {
                val (fence, cids) = requireNotNull(RuntimeQuadletCapacityTerminal.failedStage(root, bundle, expected))
                val observed = retiredCensus.snapshot(bundle.request.store)
                require(retiredCensus.quiescent(listOf(RuntimeCapacityCensus.Member(pin.spec, pin.runtimeFingerprint)), observed) &&
                    RuntimeQuadletCapacityTerminal.matchesOriginalCids(pin.spec.name, cids, observed) &&
                    RuntimeMaintenance.read(runtimeBase.resolve(pin.spec.name), pin.runtimeFingerprint)?.id == fence) {
                    "Failed-stage terminal is not quiescent under its original fence and exact CIDs"
                }
                json.decodeFromString<QuadletStageTerminalObservation>(
                    data(root.resolve("quadlet-stage.terminal.json")).decodeToString())
            }
        } }
    /** Separate one-use owner-death containment of a still-running failed StartUnit CID.
     * Missing original launch/stop ACKs remain missing; this never releases capacity.
     */
    fun emergencyContainFailedQuadlet(generation: String, expected: String): QuadletEmergencyContainment =
        RecoveryDeadline.within { locked {
            val (bundle, specs) = load(generation, expected, checkLiveInputs = false)
            require(bundle.members.size == 1 && specs.size == 1 && bundle.ownership != null &&
                specs.single().executionBackend == RuntimeExecutionBackend.QUADLET_V2)
            val pin = bundle.members.single()
            PrivateDeployment.withOrderedNativeLocks(listOf(pin.spec.name), runtimeBase) {
                require(load(generation, expected, checkLiveInputs = false).first == bundle)
                RuntimeQuadletEmergencyContainment.contain(generation, expected, pin.spec,
                    pin.runtimeFingerprint, base, runtimeBase)
            }
        } }
    /** Separate terminal observation of an interrupted original install. Neither the
     * installed policy digest nor this receipt is the missing original install ACK.
     */
    fun reconcileQuadletInstall(generation: String, expected: String, member: String): QuadletInstallTerminalObservation =
        RecoveryDeadline.within { locked {
            val (bundle, specs) = load(generation, expected)
            require(bundle.members.singleOrNull()?.spec?.name == member &&
                specs.singleOrNull()?.executionBackend == RuntimeExecutionBackend.QUADLET_V2)
            PrivateDeployment.withOrderedNativeLocks(listOf(member), runtimeBase) {
                require(load(generation, expected).first == bundle)
                RuntimeQuadletInstallReconcile().terminal(base.resolve(generation), generation, expected, specs.single())
            }
        } }
    /** Diagnostic only: the same admission calculation as install, without an
     * install intent, source copy or StartUnit. Never substitutes for rechecking
     * capacity beneath the original installer lock immediately before effects.
     */
    /** Post-start ORIGINAL trusted Forgejo job, never a source-seal or issuer-start prerequisite. */
    internal fun produceOriginalCiJob(generation: String, expected: String): ForgejoCiJobResult = mutating {
        val (bundle, _) = load(generation, expected)
        ForgejoCiOriginalJob.produce(bundle, base.resolve(generation), expected)
    }

    fun auditQuadletCapacity(generation: String, expected: String): GenerationCapacity = RecoveryDeadline.within { locked {
        val (bundle, specs) = load(generation, expected)
        require(bundle.ownership != null && specs.any { it.executionBackend == RuntimeExecutionBackend.QUADLET_V2 } &&
            !Files.exists(base.resolve(generation).resolve("stage.intent.json"), NOFOLLOW_LINKS))
        admit(bundle)
        capacity(bundle.request.store)
    } }
    /** Install disabled, immutable Quadlet sources for a sealed, fresh member. This action is
     * deliberately separate from stage: no systemd start or direct-Podman fallback occurs.
     * Hold RSS/generation and native member locks across privilege effects and live audit.
     */
    internal class QuadletInstallGateFailure(val stage: String, cause: Exception) :
        IllegalStateException("Quadlet install $stage rejected", cause)
    fun installQuadlet(generation: String, expected: String, member: String,
        installer: RuntimeQuadletInstaller = RuntimeQuadletInstaller()): QuadletInstallResult = mutating {
        require(portableInstall == null) { "Use the selected portable disabled-unit installer" }
        fun <T> gate(stage: String, effect: () -> T): T = try { effect() }
        catch (failure: Exception) { throw QuadletInstallGateFailure(stage, failure) }
        val (bundle, specs) = gate("sealed-bundle") { load(generation, expected) }
        require(bundle.request.store == RuntimeStore.CANONICAL_V2 &&
            bundle.recoverySourceArchiveSha256 == null && bundle.recoverySourceKopia == null &&
            bundle.ownedUpdate == null && bundle.ownership != null &&
            !Files.exists(base.resolve(generation).resolve("stage.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(base.resolve(generation).resolve("isolate.intent.json"), NOFOLLOW_LINKS)) {
            "Quadlet install requires an owned, unattempted fresh generation"
        }
        require(specs.any { it.name == member && it.executionBackend == RuntimeExecutionBackend.QUADLET_V2 })
        // Capacity walks other retired generations under the generation lock. Their
        // independent native member locks cannot be acquired beneath THIS member lock.
        gate("capacity") { admit(bundle) }
        PrivateDeployment.withOrderedNativeLocks(listOf(member), runtimeBase) {
            val (checked, bound) = gate("locked-inputs") { load(generation, expected) }
            require(checked == bundle && bound == specs) { "Generation changed before unit installation" }
            val spec = bound.single { it.name == member }
            gate("native-store-images-absence") { RuntimeQuadletPreflight.verify(spec) }
            gate("privileged-install-and-audit") { installer.install(base.resolve(generation), generation, expected, spec) }
        }
    }
    /** Explicit clean-site image import, separate from preparation and START. Never
     * releases an earlier generation's disk reservation to fit a new archive. */
    fun installPortableImages(): PortableImageInstallResult = mutating {
        val selected = requireNotNull(portableInstall)
        val host = selected.host
        host.requireOwner()
        val generations = GenerationCapacityRegistry.portableGenerations(base,host)
        val retainedMiB = generations.fold(0L) { charged, root ->
            val raw = data(root.resolve("bundle.json"))
            val bundle = json.decodeFromString<GenerationBundle>(raw.decodeToString(throwOnInvalidSequence = true))
            val old = PortableInstallContract.reopen(requireNotNull(bundle.request.portable))
            require(old.generationRoot == root && old.bootstrap == selected.context.bootstrap && old.policy == selected.context.policy)
            PortableOwnedInstall.open(old,selected.controllerJar).requireCompletedPreparation(bundle,ReleaseLocks.sha256(raw))
            Math.addExact(charged,Math.addExact(bundle.request.diskReservationMiB,
                GenerationManagedComponents.diskReservationMiB(bundle.request)))
        }
        val archives = selected.release.installImageRoles().keys.map(selected.release::canonicalImage).distinctBy { it.archive.sha256 }
        val unpackMiB = archives.fold(0L) { sum, image -> Math.addExact(sum,
            Math.addExact(image.archiveBytes,image.maximumUnpackedBytes).let { (it + 1048575L) / 1048576L }) }
        val memInfo = Files.newInputStream(Path.of("/proc/meminfo"),NOFOLLOW_LINKS).use { it.readNBytes(65537) }
        require(memInfo.size in 1..65536)
        val memKiB = requireNotNull(Regex("MemAvailable:[ \\t]+([0-9]+)[ \\t]+kB").matchEntire(
            memInfo.decodeToString(throwOnInvalidSequence = true).lineSequence().single { it.startsWith("MemAvailable:") }))
            .groupValues[1].toLong()
        RuntimeStore.CANONICAL_V2.verifyConfiguration(host)
        val diskMiB = minOf(Files.getFileStore(host.canonicalGraphRoot).usableSpace,Files.getFileStore(selected.context.dataRoot).usableSpace) / 1048576
        require(memKiB / 1024 >= 16384 && diskMiB >= Math.addExact(10240L,Math.addExact(unpackMiB,retainedMiB))) {
            "Insufficient selected image shipment headroom after protected floors and retained reservations"
        }
        PortableImageInstall.install(host,selected.release)
    }

    fun installPortableQuadlet(expected: String): QuadletInstallResult = mutating {
        val selected = requireNotNull(portableInstall)
        val context = selected.context
        val (bundle, specs) = load(context.generation,expected)
        require(specs.single().name == context.member &&
            Files.notExists(context.generationRoot.resolve("isolate.intent.json"), NOFOLLOW_LINKS))
        // Registry census precedes this member lock, and retains all previous reservations.
        selected.requireCapacity(bundle)
        PrivateDeployment.withOrderedNativeLocks(listOf(context.member), runtimeBase) {
            val (lockedBundle, lockedSpecs) = load(context.generation,expected)
            require(lockedBundle == bundle && lockedSpecs == specs)
            val spec = lockedSpecs.single()
            selected.requirePreparedSources(lockedBundle)
            RuntimeQuadletPreflight.verifyPortable(spec,selected.host)
            selected.requireSelectedImages(spec)
            RuntimeQuadletInstaller(host = selected.host).install(context.generationRoot,context.generation,expected,spec)
        }
    }

    private class PortableAttachedOwner(val selected: PortableOwnedInstall,val bundle: GenerationBundle,
        val expected: String,val episode: String,val verifyReady: () -> String)
    private val portableAttachedOwner = ThreadLocal<PortableAttachedOwner?>()

    /** Retain the site and member cohort for the *whole* foreground episode. Unlike the
     * finite capture deadline, ownership is never released just because a health poll timed out. */
    private fun <T> holdingPortableSite(action: () -> T): T {
        require(portableInstall != null && !generationLockHeld.get() && !mutationHeld.get())
        return GenerationRssOperations(base,rssSchedule).withExclusion {
            locked {
                mutationHeld.set(true)
                try { action() } finally { mutationHeld.remove() }
            }
        }
    }

    fun servePortable(expected: String, episode: String, previous: String? = null,
        onReady: (PortableEpisodeReady) -> Unit = {}): PortableEpisodeTerminal = holdingPortableSite {
        val selected = requireNotNull(portableInstall)
        val context = selected.context
        val (bundle,specs) = load(context.generation,expected)
        require(bundle.recoverySourceKopia == null && bundle.recoverySourceArchiveSha256 == null && bundle.ownedUpdate == null)
        require(Files.notExists(context.generationRoot.resolve("isolate.intent.json"),NOFOLLOW_LINKS))
        selected.requireCapacity(bundle,restart = previous != null) // never enumerate other members beneath this lock
        val (ci,managed) = selected.nativeServices(bundle)
        PrivateDeployment.withRetainedNativeLocks(listOf(context.member),runtimeBase) {
            require(load(context.generation,expected) == (bundle to specs))
            val spec = specs.single()
            selected.requireSelectedImages(spec)
            val lifecycle = PortableRetainedLifecycle.open(selected,bundle,expected)
            val mailbox = PortableOwnerMailbox.real(selected.host,expected)
            val predecessor = if (previous == null) {
                ci.requireInitialAdmission()
                managed.requireInitialAdmission()
                null
            } else {
                val stopped = mailbox.terminal(previous)
                val original = lifecycle.predecessor(previous)
                require(original.terminalSha256 == stopped.proofSha256)
                ci.requireRestartAdmission(previous)
                managed.requireRestartAdmission(previous)
                original
            }
            val installed = context.generationRoot.resolve("quadlet-install-${context.member}.intent.json")
            val installedResult = context.generationRoot.resolve("quadlet-install-${context.member}.result.json")
            if (predecessor == null && Files.notExists(installed,NOFOLLOW_LINKS) && Files.notExists(installedResult,NOFOLLOW_LINKS)) {
                RuntimeQuadletPreflight.verifyPortable(spec,selected.host)
                RuntimeQuadletInstaller(host = selected.host).install(context.generationRoot,context.generation,expected,spec)
            }
            selected.requireOriginalInstalledUnits(bundle,expected)
            val manifest = CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(spec.fragmentBinding))
            val routes = PortablePrivateRoutes.from(context)
            val ca = CanonicalCaddyInternalCaCustody.portable(context,bundle,expected,manifest)
            val leaves = CanonicalCaddyServedLeafReadback.portable(context,bundle,expected,manifest)
            val selectedHosts = CanonicalPrivateIngressTrust.project(manifest,spec,routes).keys
            val readinessHosts = listOf("auth","forgejo","api").map(routes::host)
            require(selectedHosts.containsAll(readinessHosts)) { "Selected graph lacks a primary retained identity or CI route" }
            fun graphServing(id: String,cid: String,store: RuntimeStore) {
                require(store == spec.store)
                val process = spec.processes.single {
                    !it.oneShot && it.id in setOf("caddy", "keycloak", "forgejo", "postgres") &&
                        id in setOf(it.id, "${selected.host.unitName(it.id)}.service")
                }
                require(lifecycle.requireProcessReady(episode,process).containerId == cid)
            }
            fun verifyReady(): String = RecoveryDeadline.within(240_000L) {
                val ready = lifecycle.requireReady(episode)
                ca.verify()
                readinessHosts.forEach(leaves::verify)
                ci.requireReady(episode)
                managed.requireReady(episode)
                ReleaseLocks.sha256(PortableOwnerEpisodes.json.encodeToString(ready).encodeToByteArray())
            }
            val hooks = PortableRetainedHooks(beforeProcessStart = { selected.host.requireOwnerLocks() },
                afterPrincipalBaoReadiness = { phase ->
                    require(phase == FragmentPhase.INSTALL)
                    if (previous == null) {
                        GenerationFreshBaoStage.installAfterOrdinaryBao(bundle,expected,selected.controllerLauncher,context)
                        GenerationFreshBaoStage.verifyPrincipalSetup(bundle,expected,context)
                    } else {
                        GenerationBaoColdRestore.reopenPortableBao(bundle,expected,selected.controllerLauncher,context)
                    }
                },afterMainReady = {
                    RecoveryDeadline.within {
                        if (previous == null) {
                            ca.record()
                            leaves.record(selectedHosts)
                        } else {
                            ca.verify()
                            selectedHosts.forEach(leaves::verify)
                        }
                        ci.start(episode,::graphServing)
                        ci.requireReady(episode)
                        managed.start(episode,::graphServing)
                        managed.requireReady(episode)
                    }
                },beforeStop = {
                    RecoveryDeadline.within {
                        managed.stop(episode)
                        managed.requireQuiescent(episode)
                        ci.stop(episode)
                        ci.requireQuiescent(episode)
                    }
                },beforeProcessStop = { process, _, prior ->
                    if (process.id == "postgres") {
                        try {
                            require(prior["forgejo"]?.nativeStopAcknowledged == true) {
                                "Forgejo writer has no original native STOP acknowledgement"
                            }
                            RecoveryDeadline.within(60_000L) { ci.observeQueueBeforePostgresStop(episode) }
                        } catch (failure: Exception) {
                            if (failure is InterruptedException || Thread.currentThread().isInterrupted) throw failure
                            val entry = PortableOwnerEpisodes.current(context.generationRoot)
                            PortableOwnerEpisodes.save(entry.directory.resolve("ci-queue-refusal.json"),failure.javaClass.simpleName)
                            // Capture requires a positive queue receipt; this optional observation cannot veto STOP.
                        }
                    }
                })
            if (predecessor == null) ci.prepareInitialSource()
            runRetainedPortableOwner(selected,bundle,expected,episode,mailbox,lifecycle,predecessor,hooks,
                PortableServingScope.PRIVATE_INSTALL,::verifyReady,onReady) {
                ci.requireQuiescent(episode)
                managed.requireQuiescent(episode)
            }
        }
    }

    /** One original foreground episode on already-held site/member locks. The native
     * lifecycle supplies quiescence; the mailbox never substitutes its own ACK for STOP. */
    private fun runRetainedPortableOwner(selected: PortableOwnedInstall,bundle: GenerationBundle,expected: String,episode: String,
        mailbox: PortableOwnerMailbox,lifecycle: PortableRetainedLifecycle,predecessor: PortableOwnerPredecessor?,
        hooks: PortableRetainedHooks,scope: PortableServingScope,verifyReady: () -> String,
        onReady: (PortableEpisodeReady) -> Unit,verifySidecarsStopped: () -> Unit): PortableEpisodeTerminal {
        val pid = ProcessHandle.current().pid()
        val attach = scope == PortableServingScope.PRIVATE_INSTALL
        val runCase: ((ReleaseAcceptanceInvocation) -> RuntimeCommandResult)? = if (!attach) null else { invocation ->
            ReleaseAcceptance(selected.context.generationRoot,LocalAcceptanceControllerProcess())
                .runPortableUnderHeldOwner(this,selected,"execute-portable-case",invocation)
        }
        return mailbox.drive(episode,predecessor?.episodeId,pid,QuadletNativeLockProof.startTicks(pid),scope,
            serve = { serving, terminal ->
                lifecycle.serve(episode,predecessor,hooks,whileServing = {
                    if (attach) portableAttachedOwner.set(PortableAttachedOwner(selected,bundle,expected,episode,verifyReady))
                    try { serving() } finally { if (attach) portableAttachedOwner.remove() }
                },afterTerminal = terminal)
            },verifyReady = verifyReady,onReady = onReady,verifyTerminal = { stopped ->
                require(stopped == lifecycle.requireQuiescent(episode))
                verifySidecarsStopped()
            },runCase = runCase)
    }

    private fun portableMailbox(expected: String): PortableOwnerMailbox {
        val selected = requireNotNull(portableInstall)
        load(selected.context.generation,expected,checkLiveInputs = false)
        return PortableOwnerMailbox.real(selected.host,expected)
    }
    fun requestPortableStop(expected: String,episode: String): PortableEpisodeRequest = portableMailbox(expected).requestStop(episode)
    fun requestPortableCase(expected: String,episode: String,sha256: String): PortableCaseRequest {
        val selected = requireNotNull(portableInstall)
        require(load(selected.context.generation,expected,checkLiveInputs = false).first.recoverySourceKopia == null) {
            "The installed engineering case is scoped only to an original private INSTALL"
        }
        val request = selected.context.generationRoot.resolve("qualification-evidence/portable-case-invocation.json")
        return portableMailbox(expected).requestCase(episode,ActivationInput(request.toString(),sha256))
    }
    fun statusPortable(expected: String,episode: String): PortableEpisodeHealth {
        val box = portableMailbox(expected)
        val nonce = "h-" + java.util.HexFormat.of().formatHex(ByteArray(8).also(java.security.SecureRandom()::nextBytes))
        val request = box.requestHealth(episode,nonce)
        val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(260)
        while (System.nanoTime() < deadline) {
            box.health(episode,nonce,request)?.let { return it }
            Thread.sleep(250)
        }
        error("No fresh portable READY response from the original owner; no status inferred")
    }

    /** This signal deliberately does NOT take the generation lock: the genuine owner
     * must retain that lock for the whole serving interval. A request cannot start,
     * stop, or replace a process by itself; the held owner verifies it before StopUnit.
     */
    /** Terminal readback only. This cannot invent an isolate.result, resume a
     * source, authorize another initializer or assert a functional restore.
     */
    fun terminalQuadletCapacity(generation: String, expected: String): QuadletCapacityTerminalObservation = mutating {
        val (bundle, specs) = load(generation, expected)
        require(base == BASE && runtimeBase == PrivateDeployment.BASE && specs.size == 1 &&
            bundle.members.size == 1 && bundle.members.single().spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2)
        RuntimeQuadletCapacityTerminal.record(base.resolve(generation), bundle, expected, runtimeBase)
    }
    /** Independent physical terminal disposition when an original serving/stop
     * result is absent. Read-only native evidence; never an original ACK or replay.
     */
    fun separateQuadletTerminal(generation: String, expected: String): QuadletSeparateTerminalDisposition = mutating {
        val (bundle, specs) = load(generation,expected)
        require(base == BASE && runtimeBase == PrivateDeployment.BASE && specs.size == 1 &&
            bundle.members.size == 1 && bundle.members.single().spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2)
        RuntimeQuadletTerminalDisposition.record(base.resolve(generation),bundle,expected,runtimeBase)
    }
    fun checkSeparateQuadletTerminal(generation: String, expected: String): QuadletSeparateTerminalDisposition =
        RecoveryDeadline.within(360_000L) { locked {
            val (bundle, specs) = load(generation,expected)
            require(base == BASE && runtimeBase == PrivateDeployment.BASE && specs.size == 1 &&
                bundle.members.size == 1 && bundle.members.single().spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2)
            RuntimeQuadletTerminalDisposition.record(base.resolve(generation),bundle,expected,runtimeBase,persist=false)
        } }
    fun verifySeparateQuadletTerminal(generation: String, expected: String): QuadletSeparateTerminalDisposition =
        RecoveryDeadline.within(360_000L) { locked {
            val (bundle,specs)=load(generation,expected)
            require(base == BASE && runtimeBase == PrivateDeployment.BASE && specs.size == 1)
            val pin=bundle.members.single()
            PrivateDeployment.withOrderedNativeLocks(listOf(pin.spec.name),runtimeBase) {
                val receipt=requireNotNull(RuntimeQuadletTerminalDisposition.read(base.resolve(generation),
                    bundle,expected,runtimeBase))
                RuntimeQuadletTerminalDisposition.requireCurrentUnits(base.resolve(generation),bundle,receipt)
                val census=RuntimeCapacityCensus()
                val observed=census.snapshot(pin.spec.store)
                require(census.quiescent(listOf(RuntimeCapacityCensus.Member(pin.spec,pin.runtimeFingerprint)),observed) &&
                    RuntimeQuadletCapacityTerminal.matchesOriginalCids(pin.spec.name,receipt.originalCids,observed) &&
                    observed.filter { it.member == pin.spec.name }.all { it.state == "exited" }) {
                    "Separate terminal receipt no longer matches the native CID state"
                }
                receipt
            }
        } }
    fun requestQuadletServeStop(generation: String, expected: String): QuadletServeStopRequest {
        require(id.matches(generation) && hash.matches(expected))
        val root = base.resolve(generation)
        directory(root)
        val bytes = data(root.resolve("bundle.json"))
        require(ReleaseLocks.sha256(bytes) == expected &&
            !Files.exists(root.resolve("quadlet-serve-stop.intent.json"), NOFOLLOW_LINKS))
        val bundle = json.decodeFromString<GenerationBundle>(bytes.decodeToString(throwOnInvalidSequence = true))
        val member = bundle.members.single()
        require(bundle.request.id == generation && member.spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2 &&
            Files.exists(root.resolve("stage.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("quadlet-serve.result.json"), NOFOLLOW_LINKS))
        val request = QuadletServeStopRequest(generation = generation, member = member.spec.name,
            bundleSha256 = expected, reason = "operator-controlled")
        save(root.resolve("quadlet-serve-stop.intent.json"), json.encodeToString(request))
        return request
    }
    /** Dedicated persistent owner process. Unlike stageQuadlet it never releases the
     * native generation/member locks while any serving systemd unit remains active.
     */
    fun serveQuadlet(generation: String, expected: String): QuadletServeResult = mutating {
        require(portableInstall == null) { "Portable START is not registered; historical owner refused" }
        val (bundle, specs) = load(generation, expected)
        require(bundle.ownership != null && bundle.request.store == RuntimeStore.CANONICAL_V2 &&
            bundle.members.size == 1 && specs.size == 1 &&
            specs.single().executionBackend == RuntimeExecutionBackend.QUADLET_V2 &&
            bundle.recoverySourceArchiveSha256 == null && bundle.recoverySourceKopia == null &&
            !Files.exists(base.resolve(generation).resolve("stage.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(base.resolve(generation).resolve("isolate.intent.json"), NOFOLLOW_LINKS)) {
            "Serving requires fresh owned single-member Quadlet generation"
        }
        // The persistent foreground owner must execute from the exact immutable
        // distribution named by the installed Quadlet helper, not a development
        // classpath that could change between the first and last StartUnit.
        PinnedBackupController.verify(requireNotNull(specs.single().fragmentBinding?.controllerSha256))
        admit(bundle) // Never audit other generations under this member's native lock.
        bundle.request.forgejoCi?.let { ForgejoCiNativeSourceAdmission.check(it,base.resolve(generation)) }
        val pin = bundle.members.single()
        val spec = specs.single()
        val baoHook = principalBaoOwnerHook(bundle, expected, pin, FragmentPhase.INSTALL)
        if (baoHook != null || spec.fragmentBinding?.phase == FragmentPhase.INSTALL.name &&
            spec.fragmentBinding.resources.containsKey("fragments/v3/canonical/r9/index.yaml"))
            GenerationR9ImageStore.verifySelected(generation,spec,
                if (baoHook != null) requireNotNull(bundle.ownership).assembly.request.inventorySha256 else null)
        PrivateDeployment.withOrderedNativeLocks(listOf(spec.name), runtimeBase) {
            require(load(generation, expected).first == bundle)
            RuntimeQuadletPreflight.verify(spec)
            val root = base.resolve(generation)
            val installIntent=root.resolve("quadlet-install-${spec.name}.intent.json")
            val installResult=root.resolve("quadlet-install-${spec.name}.result.json")
            // The installed-unit producer belongs to this same retained owner,
            // before the first stage/PREPARE intent. It installs only this
            // generation's disabled sources, reloads systemd, and audits the
            // generated/effective units; it never starts or enables them.
            if (!Files.exists(installIntent,NOFOLLOW_LINKS) &&
                !Files.exists(installResult,NOFOLLOW_LINKS))
                RuntimeQuadletInstaller().install(root,generation,expected,spec)
            val originalInstall=json.decodeFromString<QuadletInstallIntent>(
                data(installIntent).decodeToString(throwOnInvalidSequence=true))
            val originalResult=json.decodeFromString<QuadletInstallResult>(
                data(installResult).decodeToString(throwOnInvalidSequence=true))
            val rendered=RuntimeQuadlets.render(spec)
            val expectedFiles=rendered.files.mapKeys { (relative,_) ->
                (if (relative.endsWith(".container")) Path.of("/etc/containers/systemd/p0-v3")
                 else Path.of("/etc/systemd/system")).resolve(relative).toString()
            }.mapValues { ReleaseLocks.sha256(it.value.toByteArray()) }
            require(originalInstall.generation==generation && originalInstall.member==spec.name &&
                originalInstall.bundleSha256==expected &&
                originalInstall.specSha256==rendered.specSha256 &&
                originalInstall.filesSha256==expectedFiles &&
                originalInstall.stagedDestinations==expectedFiles.keys.toList() &&
                originalResult.intentSha256==ReleaseLocks.sha256(data(installIntent)) &&
                originalResult.installedAuditSha256.keys==spec.processes.map { it.id }.toSet()) {
                "Incomplete original installed-unit producer result"
            }
            // Hold the native member lock continuously through re-audit and
            // START; a dry-run is never an installed-unit result.
            val installed=RuntimeQuadletInstalledAudit()
            spec.processes.forEach { p ->
                require(installed.audit(spec,p)==originalResult.installedAuditSha256.getValue(p.id))
            }
            val stopPath = root.resolve("quadlet-serve-stop.intent.json")
            require(!Files.exists(stopPath, NOFOLLOW_LINKS))
            save(root.resolve("stage.intent.json"), json.encodeToString(GenerationIntent("stage", expected)))
            if (bundle.request.managedLanes != null) {
                val managed=root.resolve("managed")
                if (!Files.exists(managed,NOFOLLOW_LINKS)) {
                    Files.createDirectory(managed,PosixFilePermissions.asFileAttribute(privateDir))
                    FileChannel.open(root,READ).use { it.force(true) }
                }
                directory(managed)
                requireNotNull(GenerationManagedComponents.prepareInitial(bundle,root))
            }
            val memberRoot = runtimeBase.resolve(spec.name)
            val onDemandNotebook = NotebookSelectedGraph.selected(root,spec)
            var notebookSocket: NotebookParentControlSocket? = null
            var notebookActor: NotebookParentActuator? = null
            try {
                lateinit var actor: NotebookParentActuator
                val owner = RuntimeQuadletOwnerStage(root, runtimeBase,
                    afterPrincipalBaoReadiness = baoHook,
                    beforeProcessStart = { p ->
                    if (p.id == "keeper" && bundle.request.baoBootstrapOperation != null) {
                        val controller=Path.of("/mnt/media/p0-v3/runtime-supervision/releases/" +
                            requireNotNull(spec.fragmentBinding?.controllerSha256) + "/bin/p0-v3-platform")
                        GenerationFreshBaoStage.issueBeforeKeeper(bundle,expected,controller)
                    }
                    if (onDemandNotebook && p.id == "hub-controller") {
                        actor.retireOriginals()
                        notebookSocket = NotebookParentControlSocket(root,spec.name,
                            pin.inputHashes.getValue("jupyterhub-hub-settings.json"),actor,runtimeBase)
                        requireNotNull(notebookSocket).start()
                    }
                })
                if (onDemandNotebook) actor = NotebookParentActuator(bundle,pin,root,expected,owner,
                    runtimeRoot=runtimeBase).also { notebookActor = it }
                val statuses = owner.stage(bundle, expected, pin)
                require(statuses.size == spec.processes.size)
                save(root.resolve("${spec.name}.stage.result.json"), json.encodeToString(statuses))
                save(root.resolve("stage.result.json"), json.encodeToString(GenerationOutcome("stage", expected, true)))
                if (spec.processes.singleOrNull { it.id == "caddy" }?.files?.any {
                    it.file == "onlyoffice-office-web.pem" && it.target == "/run/secrets/office-web.pem"
                } == true) {
                    val selected = if (baoHook != null) CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(spec.fragmentBinding))
                        else PackagedGraphFragment.pendingV3R9().first
                    CanonicalCaddyInternalCaCustody(root,bundle,expected,selected).record()
                    CanonicalCaddyServedLeafReadback(root,bundle,expected,selected).record(
                        CanonicalPrivateIngressTrust.project(selected,spec).keys)
                    CanonicalCaddyCaseTlsBundle(root,bundle,expected,selected).sealAll()
                }
                bundle.request.forgejoCi?.let { ci ->
                    // Only after original Caddy issuer/current SNI readback. The
                    // pending source plan contains no future CA, IP or token ACK.
                    ForgejoCiNativeAccountOwner.provision()
                    ForgejoCiNativeSourceAdmission.requirePristineAccountNamespace(ci)
                    ForgejoCiNativeSystemd.start(bundle,root)
                }
                if (bundle.request.managedLanes != null) {
                    val controller=Path.of("/mnt/media/p0-v3/runtime-supervision/releases/" +
                        requireNotNull(spec.fragmentBinding?.controllerSha256) + "/bin/p0-v3-platform")
                    ManagedOriginalIdentityEnrollment.provision(bundle,root,expected,controller)
                    requireNotNull(GenerationManagedComponents.startInitial(bundle,root))
                }
                // A monotonic deadline is inherited by every native subprocess. Budget
                // the last 180 seconds for a bounded, original controlled StopUnit.
                while (!Files.exists(stopPath, NOFOLLOW_LINKS) && RecoveryDeadline.remainingMillis() > 180_000L) {
                    Thread.sleep(500)
                }
                if (!Files.exists(stopPath, NOFOLLOW_LINKS)) save(stopPath, json.encodeToString(
                    QuadletServeStopRequest(generation = generation, member = spec.name,
                        bundleSha256 = expected, reason = "monotonic-deadline")))
                val request = json.decodeFromString<QuadletServeStopRequest>(data(stopPath).decodeToString(throwOnInvalidSequence = true))
                require(request.schemaVersion == 1 && request.generation == generation &&
                    request.bundleSha256 == expected && request.member == spec.name &&
                    request.reason in setOf("operator-controlled", "monotonic-deadline"))
                notebookSocket?.close()
                notebookSocket = null
                notebookActor?.retireForShutdown()
                if (bundle.request.managedLanes != null)
                    requireNotNull(GenerationManagedComponents.isolate(bundle,root,"serve-stop"))
                if (bundle.request.forgejoCi != null)
                    require(ForgejoCiNativeSystemd.stopIfOwned(bundle,root))
                val stopped = owner.stop(bundle, expected, pin)
                RuntimeMaintenance.create(memberRoot, pin.runtimeFingerprint, "update", null)
                QuadletServeResult(bundleSha256 = expected, stoppedCids = stopped, fenced = true).also {
                    save(root.resolve("quadlet-serve.result.json"), json.encodeToString(it))
                }
            } catch (failure: Exception) {
                val interrupted = Thread.interrupted() || failure is InterruptedException
                // Only a completed original managed START may receive one original
                // isolation attempt. Missing result is uncertain, never inferred
                // from a live broker socket or used to replay a partial START.
                if (Files.exists(root.resolve("managed-start.result.json"),NOFOLLOW_LINKS) &&
                    !Files.exists(root.resolve("managed-isolate-serve-failure.intent.json"),NOFOLLOW_LINKS) &&
                    !Files.exists(root.resolve("managed-isolate-serve-stop.intent.json"),NOFOLLOW_LINKS))
                    try { requireNotNull(GenerationManagedComponents.isolate(bundle,root,"serve-failure")) }
                    catch (isolation: Exception) { failure.addSuppressed(isolation) }
                if (Files.exists(root.resolve("stage.result.json"),NOFOLLOW_LINKS) &&
                    bundle.request.forgejoCi != null)
                    try { require(ForgejoCiNativeSystemd.stopIfOwned(bundle,root)) }
                    catch (isolation: Exception) { failure.addSuppressed(isolation) }
                try { RuntimeMaintenance.create(memberRoot, pin.runtimeFingerprint, "update", null) }
                catch (fence: Exception) { failure.addSuppressed(fence) }
                // A failed stage performs its own one-shot stop attempts. Never replay
                // any of them here; absence of a result is a retained uncertainty.
                if (interrupted) Thread.currentThread().interrupt()
                throw failure
            } finally {
                notebookSocket?.close()
            }
        }
    }
    /** Read-only installed-unit, original import, resource and fence gate for
     * a restored Quadlet target. No fence removal or systemd StartUnit here.
     */
    fun auditImportedQuadletServing(generation: String, expected: String): String =
        RecoveryDeadline.within { locked {
            val (bundle, specs) = load(generation, expected)
            val pin = bundle.members.single()
            val spec = specs.single()
            val snapshot = requireNotNull(bundle.recoverySourceKopia)
            val root = base.resolve(generation)
            val outcome = json.decodeFromString<GenerationOutcome>(data(root.resolve("import.result.json")).decodeToString())
            val receipt = json.decodeFromString<KopiaSnapshotReceipt>(data(root.resolve("recovery.source.json")).decodeToString())
            val volumes = json.decodeFromString<List<QuadletColdImportVolumeResult>>(
                data(root.resolve("quadlet-import-member.result.json")).decodeToString())
            require(bundle.ownership == null && bundle.request.store == RuntimeStore.CANONICAL_V2 &&
                spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2 && spec.processes.none { it.oneShot } &&
                outcome.action == "restore-import" && outcome.passed && outcome.bundleSha256 == expected &&
                receipt == snapshot && volumes.map { it.volume } == spec.volumes.map { it.id } &&
                !Files.exists(root.resolve("stage.intent.json"), NOFOLLOW_LINKS))
            val fence = requireNotNull(RuntimeMaintenance.read(runtimeBase.resolve(spec.name), pin.runtimeFingerprint))
            require(fence.reason == "restore" && fence.id == outcome.fences[spec.name])
            admit(bundle)
            RuntimeQuadletResources(root, runtimeBase).auditProvisioned(spec, pin.runtimeFingerprint, pin.inputHashes)
            val installed = RuntimeQuadletInstalledAudit()
            spec.processes.forEach { installed.audit(spec, it) }
            fence.id
        } }
    private fun principalBaoOwnerHook(bundle: GenerationBundle, expected: String, pin: GenerationPin,
        requiredPhase: FragmentPhase): ((FragmentPhase) -> Unit)? {
        val phase = quadletPrincipalBaoPhase(bundle, pin) ?: return null
        require(phase == requiredPhase)
        val controller = Path.of("/mnt/media/p0-v3/runtime-supervision/releases/" +
            requireNotNull(pin.spec.fragmentBinding?.controllerSha256) + "/bin/p0-v3-platform")
        return { observed ->
            require(observed == phase)
            when (phase) {
                FragmentPhase.INSTALL -> {
                    GenerationFreshBaoStage.installAfterOrdinaryBao(bundle, expected, controller)
                    GenerationFreshBaoStage.verifyPrincipalSetup(bundle, expected)
                }
                FragmentPhase.RESTORE -> {
                    GenerationBaoColdRestore.startAfterImportedBao(bundle, expected, controller)
                    GenerationBaoColdRestore.verifyRestoredPrincipalSetup(bundle, expected)
                }
            }
        }
    }

    /** Serve only an independently volume-verified recovered target through the
     * same installed systemd units and retained foreground CID owner as a fresh
     * installation. The source initializer is never invoked on this target.
     */
    fun serveImportedQuadlet(generation: String, expected: String): QuadletServeResult = mutating {
        val (bundle, specs) = load(generation, expected)
        val snapshot = requireNotNull(bundle.recoverySourceKopia)
        require(bundle.request.store == RuntimeStore.CANONICAL_V2 && bundle.ownership == null &&
            bundle.recoverySourceArchiveSha256 == null && bundle.members.size == 1 && specs.size == 1 &&
            specs.single().executionBackend == RuntimeExecutionBackend.QUADLET_V2 &&
            specs.single().processes.none { it.oneShot })
        val root = base.resolve(generation)
        // The foreground owner and the effective unit helpers must execute the
        // SAME immutable controller. Reject a development binary BEFORE the
        // first one-use delegation or restore-fence release intent.
        PinnedBackupController.verify(requireNotNull(specs.single().fragmentBinding?.controllerSha256))
        val imported = json.decodeFromString<GenerationOutcome>(data(root.resolve("import.result.json")).decodeToString())
        val intent = json.parseToJsonElement(data(root.resolve("import.intent.json")).decodeToString()).jsonObject
        val verificationId = requireNotNull(intent["verificationId"])?.jsonPrimitive?.content ?: error("Missing scratch verification")
        val original = snapshot.generation
        val sourceRoot = base.resolve(original)
        val sourceBundle = snapshot.bundleSha256
        val originalBundle = load(original, sourceBundle).first
        val terminal = requireNotNull(RuntimeQuadletCapacityTerminal.read(sourceRoot, originalBundle, sourceBundle))
        val verified = GenerationRecovery.validateKopia(sourceRoot.resolve("kopia-verifications/$verificationId/recovered"), snapshot)
        require(imported.action == "restore-import" && imported.passed && imported.bundleSha256 == expected &&
            imported.fences[specs.single().name] != null && verified.bundle == originalBundle &&
            json.decodeFromString<GenerationRecoveryCheck>(data(root.resolve("recovery.check.json")).decodeToString()) == verified.check &&
            !Files.exists(root.resolve("stage.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("quadlet-serve-stop.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("isolate.intent.json"), NOFOLLOW_LINKS))
        admit(bundle)
        val pin = bundle.members.single()
        val spec = specs.single()
        val baoHook = principalBaoOwnerHook(bundle, expected, pin, FragmentPhase.RESTORE)
        PrivateDeployment.withOrderedNativeLocks(listOf(originalBundle.members.single().spec.name, spec.name), runtimeBase) {
            require(RuntimeQuadletColdCapture(sourceRoot, originalBundle, sourceBundle, runtimeBase)
                .audit(originalBundle.members.single().spec, false).maintenanceId == terminal.fenceId)
            val memberRoot = runtimeBase.resolve(spec.name)
            val fence = requireNotNull(RuntimeMaintenance.read(memberRoot, pin.runtimeFingerprint))
            require(fence.id == imported.fences.getValue(spec.name) && fence.reason == "restore" &&
                fence.stageTarget == null)
            // Original release intent precedes removing the native restore fence.
            // A failed/unknown release must not be repeated or made into a new initializer.
            save(root.resolve("quadlet-import-release.intent.json"), json.encodeToString(mapOf(
                "bundleSha256" to expected, "member" to spec.name, "fenceId" to fence.id,
                "importResultSha256" to ReleaseLocks.sha256(data(root.resolve("import.result.json"))))))
            val stopPath = root.resolve("quadlet-serve-stop.intent.json")
            save(root.resolve("stage.intent.json"), json.encodeToString(GenerationIntent("stage", expected)))
            val onDemandNotebook = NotebookSelectedGraph.selected(root,spec)
            var notebookSocket: NotebookParentControlSocket? = null
            var notebookActor: NotebookParentActuator? = null
            try {
                RuntimeMaintenance.remove(memberRoot, pin.runtimeFingerprint, fence.id)
                require(RuntimeMaintenance.read(memberRoot, pin.runtimeFingerprint) == null)
                save(root.resolve("quadlet-import-release.result.json"), json.encodeToString(mapOf(
                    "bundleSha256" to expected, "fenceId" to fence.id, "released" to "true")))
                lateinit var actor: NotebookParentActuator
                val owner = RuntimeQuadletOwnerStage(root, runtimeBase,
                    afterPrincipalBaoReadiness = baoHook,
                    beforeProcessStart = { p ->
                    if (p.id == "keeper" && bundle.request.recoveredBaoOriginal != null) {
                        val controller=Path.of("/mnt/media/p0-v3/runtime-supervision/releases/" +
                            requireNotNull(spec.fragmentBinding?.controllerSha256) + "/bin/p0-v3-platform")
                        GenerationBaoColdRestore.startAfterImportedBao(bundle,expected,controller)
                    }
                    if (onDemandNotebook && p.id == "hub-controller") {
                        actor.retireOriginals()
                        notebookSocket = NotebookParentControlSocket(root,spec.name,
                            pin.inputHashes.getValue("jupyterhub-hub-settings.json"),actor,runtimeBase)
                        requireNotNull(notebookSocket).start()
                    }
                })
                if (onDemandNotebook) actor = NotebookParentActuator(bundle,pin,root,expected,owner,
                    runtimeRoot=runtimeBase).also { notebookActor = it }
                val statuses = owner.stage(bundle, expected, pin)
                require(statuses.size == spec.processes.size)
                save(root.resolve("${spec.name}.stage.result.json"), json.encodeToString(statuses))
                save(root.resolve("stage.result.json"), json.encodeToString(GenerationOutcome("stage", expected, true)))
                if (spec.processes.singleOrNull { it.id == "caddy" }?.files?.any {
                    it.file == "onlyoffice-office-web.pem" && it.target == "/run/secrets/office-web.pem"
                } == true) {
                    val selected=PackagedGraphFragment.pendingV3R9().first
                    CanonicalCaddyInternalCaCustody(root,bundle,expected,selected).record()
                    CanonicalCaddyServedLeafReadback(root,bundle,expected,selected).record(
                        CanonicalPrivateIngressTrust.project(selected,spec).keys)
                    CanonicalCaddyCaseTlsBundle(root,bundle,expected,selected).sealAll()
                }
                bundle.request.recoveredForgejoCiTarget?.let {
                    // Isolated target gets its own issuer/leaf and private IP;
                    // original source trust is never reused in RESTORE.
                    ForgejoCiNativeSystemd.start(bundle,root,recovered=true)
                }
                if (bundle.request.managedLanes != null) {
                    ManagedSavedRestoreCaseProjection.requireDeferred(root, null, ReleaseGeneration(generation, expected))
                    // PKCE owner authorization is issued ONLY by the now-running
                    // isolated target Keycloak, not captured source sessions. Hold
                    // this original foreground owner while awaiting its bounded
                    // operator grant; no managed credential effect is attempted.
                    val deadline=System.nanoTime()+java.util.concurrent.TimeUnit.MINUTES.toNanos(5)
                    val anchor=Path.of("/mnt/media/p0-v3/release-bootstrap-anchors/managed-lanes/$generation")
                    while (!Files.exists(anchor.resolve("recovery-admin-grant.json"),NOFOLLOW_LINKS) ||
                        !Files.exists(anchor.resolve("recovery-owner-bearer"),NOFOLLOW_LINKS)) {
                        require(System.nanoTime()<deadline && !Files.exists(stopPath,NOFOLLOW_LINKS)) {
                            "Isolated target owner PKCE grant absent; no issuer revision attempted"
                        }
                        Thread.sleep(250)
                    }
                    val controller=Path.of("/mnt/media/p0-v3/runtime-supervision/releases/" +
                        requireNotNull(spec.fragmentBinding?.controllerSha256) + "/bin/p0-v3-platform")
                    ManagedOriginalIdentityEnrollment.provision(bundle,root,expected,controller)
                    requireNotNull(GenerationManagedComponents.startRecovered(bundle,root))
                }
                while (!Files.exists(stopPath, NOFOLLOW_LINKS) && RecoveryDeadline.remainingMillis() > 180_000L) Thread.sleep(500)
                if (!Files.exists(stopPath, NOFOLLOW_LINKS)) save(stopPath, json.encodeToString(
                    QuadletServeStopRequest(generation = generation, member = spec.name,
                        bundleSha256 = expected, reason = "monotonic-deadline")))
                val request = json.decodeFromString<QuadletServeStopRequest>(data(stopPath).decodeToString())
                require(request.schemaVersion == 1 && request.generation == generation && request.member == spec.name &&
                    request.bundleSha256 == expected && request.reason in setOf("operator-controlled", "monotonic-deadline"))
                notebookSocket?.close()
                notebookSocket = null
                notebookActor?.retireForShutdown()
                if (bundle.request.managedLanes != null)
                    requireNotNull(GenerationManagedComponents.isolate(bundle,root,"serve-stop"))
                if (bundle.request.recoveredForgejoCiTarget != null)
                    require(ForgejoCiNativeSystemd.stopIfOwned(bundle,root))
                val stopped = owner.stop(bundle, expected, pin)
                RuntimeMaintenance.create(memberRoot, pin.runtimeFingerprint, "update", null)
                QuadletServeResult(bundleSha256 = expected, stoppedCids = stopped, fenced = true).also {
                    save(root.resolve("quadlet-serve.result.json"), json.encodeToString(it))
                }
            } catch (failure: Exception) {
                val interrupted = Thread.interrupted() || failure is InterruptedException
                if (Files.exists(root.resolve("managed-start.result.json"),NOFOLLOW_LINKS) &&
                    !Files.exists(root.resolve("managed-isolate-serve-failure.intent.json"),NOFOLLOW_LINKS) &&
                    !Files.exists(root.resolve("managed-isolate-serve-stop.intent.json"),NOFOLLOW_LINKS))
                    try { requireNotNull(GenerationManagedComponents.isolate(bundle,root,"serve-failure")) }
                    catch (isolation: Exception) { failure.addSuppressed(isolation) }
                if (Files.exists(root.resolve("stage.result.json"),NOFOLLOW_LINKS) &&
                    bundle.request.recoveredForgejoCiTarget != null)
                    try { require(ForgejoCiNativeSystemd.stopIfOwned(bundle,root)) }
                    catch (isolation: Exception) { failure.addSuppressed(isolation) }
                if (Files.exists(root.resolve("stage.result.json"),NOFOLLOW_LINKS) &&
                    !Files.exists(root.resolve("quadlet-serve.result.json"),NOFOLLOW_LINKS) &&
                    pin.spec.processes.none { Files.exists(root.resolve(
                        "quadlet-stop-${spec.name}-${it.id}.intent.json"),NOFOLLOW_LINKS) })
                    try { RuntimeQuadletOwnerStage(root,runtimeBase).stop(bundle,expected,pin) }
                    catch (isolation: Exception) { failure.addSuppressed(isolation) }
                try { RuntimeMaintenance.create(memberRoot, pin.runtimeFingerprint, "update", null) }
                catch (fenceFailure: Exception) { failure.addSuppressed(fenceFailure) }
                if (interrupted) Thread.currentThread().interrupt()
                throw failure
            } finally {
                notebookSocket?.close()
            }
        }
    }
    /** Single owned private development member: systemd/Quadlet owns process starts.
     * No direct-Podman backend is selected. A failed/uncertain original retains its
     * reservation and fences; the owner never calls stage() as a fallback.
     */
    fun stageQuadlet(generation: String, expected: String): GenerationOutcome = mutating {
        require(portableInstall == null) { "Portable START is not registered; historical stage refused" }
        val (bundle, specs) = load(generation, expected)
        require(bundle.ownership != null && bundle.request.store == RuntimeStore.CANONICAL_V2 &&
            bundle.members.size == 1 && specs.size == 1 &&
            specs.single().executionBackend == RuntimeExecutionBackend.QUADLET_V2 &&
            bundle.recoverySourceArchiveSha256 == null && bundle.recoverySourceKopia == null &&
            !Files.exists(base.resolve(generation).resolve("stage.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(base.resolve(generation).resolve("isolate.intent.json"), NOFOLLOW_LINKS)) {
            "Quadlet stage requires a fresh owned single-member private generation"
        }
        val pin = bundle.members.single()
        val spec = specs.single()
        require(spec.processes.all { it.oneShot }) {
            "Native serving-unit foreground custody is not implemented; do not start even an initializer"
        }
        admit(bundle) // Retired-generation audits must precede this member's native lock.
        PrivateDeployment.withOrderedNativeLocks(listOf(spec.name), runtimeBase) {
            require(load(generation, expected).first == bundle)
            RuntimeQuadletPreflight.verify(spec)
            val root = base.resolve(generation)
            save(root.resolve("stage.intent.json"), json.encodeToString(GenerationIntent("stage", expected)))
            try {
                val statuses = RuntimeQuadletOwnerStage(root, runtimeBase).stage(bundle, expected, pin)
                require(statuses.size == spec.processes.size)
                save(root.resolve("${spec.name}.stage.result.json"), json.encodeToString(statuses))
                GenerationOutcome("stage", expected, true).also {
                    save(root.resolve("stage.result.json"), json.encodeToString(it))
                }
            } catch (failure: Exception) {
                val interrupted = Thread.interrupted() || failure is InterruptedException
                try {
                    GenerationOutcome("stage", expected, false, failure.javaClass.name).also {
                        save(root.resolve("stage.result.json"), json.encodeToString(it))
                    }
                } finally { if (interrupted) Thread.currentThread().interrupt() }
            }
        }
    }
    /** BEFORE any successor seal: exactly the serving owner's live retained-
     * generation capacity planner and native-lock census, not a source budget.
     * The synthetic prospective pins are never saved or treated as an ACK. */
    fun prospectiveLiveAdmission(plan:AssemblyPlan,contract:SiteOwnership,approvedHosts:Set<String>):String = mutating {
        prospectiveLiveAdmissionLocked(plan,contract,approvedHosts)
    }
    private fun prospectiveLiveAdmissionLocked(plan:AssemblyPlan,contract:SiteOwnership,approvedHosts:Set<String>):String {
        val principal = plan.generation.baoBootstrapOperation?.principalInfrastructure == true
        if (principal) CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(plan.specs.single().fragmentBinding))
        require(base==BASE && runtimeBase==PrivateDeployment.BASE &&
            !Files.exists(base.resolve(plan.generation.id),NOFOLLOW_LINKS) &&
            (plan.generation.id in setOf(GenerationAfterQ07Lineage.generation,GenerationAfterQ74Lineage.generation) ||
                plan.generation.q07CurrentAfterQ74!=null) &&
            plan.specs.size==1 && plan.specs.single().processes.size == (if (principal) CanonicalSharedYamlGraph.PRINCIPAL_INSTALL_PROCESSES else 134) &&
            plan.generation.members.size==1)
        if(plan.generation.q07CurrentAfterQ74!=null) {
            val pin=requireNotNull(plan.generation.q07CurrentAfterQ74)
            GenerationFreshRetainedSuccessorSource.prospective(plan.generation.id,pin)
            val (q07,specs)=load(Q07PartialInstalledUnitTerminal.generation,
                GenerationFreshRetainedSuccessorSource.q07BundleSha256,checkLiveInputs=false)
            require(specs.size==1 && q07.ownership!=null)
            PrivateDeployment.withOrderedNativeLocks(listOf(specs.single().name),runtimeBase) {
                GenerationFreshRetainedSuccessorSource.verifyLive(plan.generation.id,pin,q07)
            }
        } else {
        val qc3=base.resolve("q-c3a7a9e29391/qc3-pre-native-capacity-no-start-v1.disposition.json")
        GenerationAfterCapacityRefusalLineage.verify(
            requireNotNull(plan.generation.qc3PreparedNoStartPredecessor),
            requireNotNull(plan.generation.uncertainNativeImportPredecessor),
            requireNotNull(plan.generation.isolatedRootlessProbePredecessor))
        Qc3PreparedNoStartTerminal.verify(ActivationInput(qc3.toString(),
            ReleaseLocks.sha256(ReleasePrivateFiles.read(qc3,1048576))))
        GenerationAfterQ273Lineage.verify(requireNotNull(plan.generation.q273UncertainImportPredecessor),
            requireNotNull(plan.generation.qc3PreparedNoStartPredecessor),
            requireNotNull(plan.generation.uncertainNativeImportPredecessor),
            requireNotNull(plan.generation.isolatedRootlessProbePredecessor))
        WorklaneLateBrokerImportProof.verifySelected(requireNotNull(plan.generation.managedLanes).native.worklane)
        GenerationAfterQ583Lineage.verify(requireNotNull(plan.generation.q583PreparedNoStartPredecessor),
            requireNotNull(plan.generation.isolatedFullWorklanePreparePredecessor),
            requireNotNull(plan.generation.q273UncertainImportPredecessor),
            requireNotNull(plan.generation.qc3PreparedNoStartPredecessor),
            requireNotNull(plan.generation.uncertainNativeImportPredecessor),
            requireNotNull(plan.generation.isolatedRootlessProbePredecessor))
        WorklaneFullPrepareReturnProbe.verifyLive(
            requireNotNull(plan.generation.isolatedFullWorklanePreparePredecessor))
        GenerationAfterQ9bLineage.verify(requireNotNull(plan.generation.q9bColdPreparedUninstalledPredecessor),
            requireNotNull(plan.generation.q583PreparedNoStartPredecessor),
            requireNotNull(plan.generation.isolatedFullWorklanePreparePredecessor),
            requireNotNull(plan.generation.q273UncertainImportPredecessor),
            requireNotNull(plan.generation.qc3PreparedNoStartPredecessor),
            requireNotNull(plan.generation.uncertainNativeImportPredecessor),
            requireNotNull(plan.generation.isolatedRootlessProbePredecessor))
        GenerationAfterQ07Lineage.verify(requireNotNull(plan.generation.q07PartialInstalledPredecessor),
            requireNotNull(plan.generation.q9bColdPreparedUninstalledPredecessor),
            requireNotNull(plan.generation.q583PreparedNoStartPredecessor),
            requireNotNull(plan.generation.isolatedFullWorklanePreparePredecessor),
            requireNotNull(plan.generation.q273UncertainImportPredecessor),
            requireNotNull(plan.generation.qc3PreparedNoStartPredecessor),
            requireNotNull(plan.generation.uncertainNativeImportPredecessor),
            requireNotNull(plan.generation.isolatedRootlessProbePredecessor))
        if(plan.generation.id==GenerationAfterQ74Lineage.generation)
            GenerationAfterQ74Lineage.verify(requireNotNull(plan.generation.q74ImportedInstalledPredecessor),
                requireNotNull(plan.generation.q07PartialInstalledPredecessor),
                requireNotNull(plan.generation.q9bColdPreparedUninstalledPredecessor),
                requireNotNull(plan.generation.q583PreparedNoStartPredecessor),
                requireNotNull(plan.generation.isolatedFullWorklanePreparePredecessor),
                requireNotNull(plan.generation.q273UncertainImportPredecessor),
                requireNotNull(plan.generation.qc3PreparedNoStartPredecessor),
                requireNotNull(plan.generation.uncertainNativeImportPredecessor),
                requireNotNull(plan.generation.isolatedRootlessProbePredecessor))
        }
        val bound=SiteOwnerships.bind(plan,contract,approvedHosts)
        val request=plan.generation
        requireNotNull(request.managedLanes).let { managed ->
            FreshManagedNativeSelection.requireProspectiveSelectedPlan(managed)
            GenerationR9ManagedPlan.requireProspectiveMaterialize(managed,base.resolve(request.id))
            ManagedBrokerHostSource.requireSelectedOAuthAuthority(request.id,
                requireNotNull(managed.native.brokerHost))
            RootlessVfsGraphCensus.Selected.fromPlan(base.resolve(request.id),managed).also { selected ->
                require(selected.graph==base.resolve(request.id).resolve("managed/control/data/containers/storage"))
                selected.requireStorage(ReleasePrivateFiles.read(Path.of(
                    "/mnt/media/p0-v3/release-bootstrap-anchors/managed-lanes/${request.id}/source-storage.conf"),1048576))
            }
        }
        val controller=if(request.q07CurrentAfterQ74!=null)
            requireNotNull(plan.summary.request.quadletControllerSha256)
        else requireNotNull(request.releaseCandidateSha256)
        PinnedBackupController.verifyDistribution(Path.of("/mnt/media/p0-v3/runtime-supervision/releases/"+
            controller),controller,"p0-v3-platform")
        val selected=plan.specs.single()
        GenerationR9ImageStore.verifySelected(request.id,selected,
            if (principal) plan.summary.request.inventorySha256 else null)
        ForgejoCiNativeSourceAdmission.checkProspective(requireNotNull(request.forgejoCi))
        RuntimeQuadletPreflight.verify(selected)
        val specSha=ReleaseLocks.sha256(json.encodeToString(selected).toByteArray())
        val resource=GenerationCapacityPlanner.plan(plan.specs,request.diskReservationMiB,request.workingBudget)
        val provisional=GenerationBundle(request,
            listOf(GenerationPin(request.members.single(),specSha,emptyMap(),specSha,selected)),
            resource.install.memoryMiB,ownership=bound)
        admit(provisional)
        return "same-live-admit-passed:old-q4d-q273-q9b-q07-q74-physical-disk-retained:synthetic-prospective-pins-not-sealed"
    }
    private fun admit(bundle: GenerationBundle, workers: Int = 0) {
        val measured = capacity(bundle.request.store)
        RuntimeLockBudget.requireAvailable(measured.availableRuntimeLocks, bundle.members.map { it.spec }, workers)
        var reservedMemory = 0L
        var reservedDisk = 0L
        val retired = mutableListOf<Triple<GenerationBundle, List<PrivateDeploymentSpec>, List<GenerationOutcome>>>()
        val quadletTerminalCids = mutableMapOf<String, Map<String, String>>()
        val separatelyDisposedMembers = mutableSetOf<String>()
        val retainedUncertainImports = mutableListOf<GenerationBundle>()
        val retainedPartialInstalled = mutableListOf<GenerationBundle>()
        val selectedNative = mutableListOf<RuntimeCapacityCensus.Member>()
        Files.list(base).use { paths ->
            val entries = paths.filter { it.fileName.toString() != "generation.lock" }.limit(4097).toList()
            require(entries.size <= 4096) { "Generation registry bound reached; no automatic evidence deletion" }
            for (path in entries) {
                if (!GenerationCapacityRegistry.isGeneration(path,base == BASE,UnixSystem().uid)) continue
                directory(path)
                val begin = path.resolve("stage.intent.json")
                if (base==BASE && path.fileName.toString()==Q07PartialInstalledUnitTerminal.generation &&
                    Files.exists(path.resolve("quadlet-install-q-083e9b7d2a64-v2.intent.json"),NOFOLLOW_LINKS)) {
                    require(!Files.exists(begin,NOFOLLOW_LINKS))
                    val bytes=data(path.resolve("bundle.json"))
                    val existing=json.decodeFromString<GenerationBundle>(bytes.decodeToString())
                    ordered(existing.request)
                    val record=path.resolve("partial-disabled-quadlet-install-umask-v1.disposition.json")
                    val terminal=Q07PartialInstalledUnitTerminal.verify(ActivationInput(
                        record.toString(),ReleaseLocks.sha256(ReleasePrivateFiles.read(record,262144))))
                    require(existing.request.id==terminal.generation &&
                        ReleaseLocks.sha256(bytes)==terminal.bundleSha256 &&
                        existing.members.single().spec.name==terminal.member)
                    retainedPartialInstalled+=existing
                    if (existing.request.store==bundle.request.store)
                        selectedNative+=RuntimeCapacityCensus.Member(existing.members.single().spec,
                            existing.members.single().runtimeFingerprint)
                    reservedDisk=Math.addExact(reservedDisk,existing.request.diskReservationMiB)
                    continue
                }
                if (!Files.exists(begin, NOFOLLOW_LINKS)) continue
                val intent = json.decodeFromString<GenerationIntent>(data(begin).decodeToString())
                require(intent.action in setOf("stage", "restore-import")) { "Invalid capacity reservation intent" }
                val bytes = data(path.resolve("bundle.json"))
                require(ReleaseLocks.sha256(bytes) == intent.bundleSha256) { "Reserved generation changed" }
                val existing = json.decodeFromString<GenerationBundle>(bytes.decodeToString())
                ordered(existing.request)
                require(existing.request.id == path.fileName.toString() && existing.memoryReservationMiB > 0) { "Invalid reservation" }
                if (existing.request.store==bundle.request.store)
                    selectedNative+=existing.members.map { RuntimeCapacityCensus.Member(it.spec,it.runtimeFingerprint) }
                // Imported startup is admitted against the existing sealed target, not charged twice.
                // The caller validates its completed import before reaching this admission boundary.
                if (existing.request.id == bundle.request.id) {
                    require(existing == bundle) { "Existing target reservation differs from sealed startup" }
                    continue
                }
                if (base==BASE && existing.request.id==Q74ImportedImageInstalledUnitTerminal.generation) {
                    val record=path.resolve("imported-image-installed-disabled-units-uncertain-prepare-v1.disposition.json")
                    val terminal=Q74ImportedImageInstalledUnitTerminal.verify(ActivationInput(
                        record.toString(),ReleaseLocks.sha256(ReleasePrivateFiles.read(record,262144))))
                    require(terminal.bundleSha256==intent.bundleSha256 &&
                        !Files.exists(path.resolve("stage.result.json"),NOFOLLOW_LINKS))
                    retainedUncertainImports+=existing
                    reservedDisk=Math.addExact(reservedDisk,existing.request.diskReservationMiB)
                    continue
                }
                if (base==BASE && existing.request.id==Q9bColdPreparedUninstalledTerminal.generation) {
                    val record=path.resolve("cold-three-lane-prepare-uninstalled-stage-v1.disposition.json")
                    val terminal=Q9bColdPreparedUninstalledTerminal.verify(ActivationInput(
                        record.toString(),ReleaseLocks.sha256(ReleasePrivateFiles.read(record,1048576))))
                    require(terminal.bundleSha256==intent.bundleSha256 &&
                        existing.members.single().spec.name==terminal.member &&
                        !Files.exists(path.resolve("stage.result.json"),NOFOLLOW_LINKS))
                    retainedUncertainImports+=existing
                    reservedDisk=Math.addExact(reservedDisk,existing.request.diskReservationMiB)
                    continue
                }
                if (base==BASE && existing.request.id==Q273UncertainManagedImportTerminal.generation) {
                    val terminal=Q273UncertainManagedImportTerminal.verify(ActivationInput(
                        path.resolve("uncertain-native-worklane-manifest-import-v1.disposition.json").toString(),
                        ReleaseLocks.sha256(ReleasePrivateFiles.read(path.resolve(
                            "uncertain-native-worklane-manifest-import-v1.disposition.json"),1048576))))
                    require(terminal.bundleSha256==intent.bundleSha256 &&
                        existing.members.single().spec.name==terminal.member &&
                        !Files.exists(path.resolve("stage.result.json"),NOFOLLOW_LINKS))
                    // Its manifest and VFS image are NOT a completed PREPARE.
                    // Only inactive RAM may be unreserved; all disk stays charged.
                    retainedUncertainImports+=existing
                    reservedDisk=Math.addExact(reservedDisk,existing.request.diskReservationMiB)
                    continue
                }
                if (base==BASE && existing.request.id=="q-4d3c1cb287e5") {
                    val terminal=ManagedUncertainImageImportTerminal.verify(ActivationInput(
                        path.resolve("uncertain-native-worklane-import-v1.disposition.json").toString(),
                        "d731a2136e435d3e1bfa5b183a0c74a6cf987788376c7f5df292c4315c7451bb"))
                    require(terminal.bundleSha256==intent.bundleSha256 &&
                        existing.members.single().spec.name==terminal.member &&
                        !Files.exists(path.resolve("stage.result.json"),NOFOLLOW_LINKS))
                    // Physical original graph/state and the FULL old disk reservation
                    // remain charged. Only inactive process RAM is eligible for release.
                    retainedUncertainImports+=existing
                    reservedDisk=Math.addExact(reservedDisk,existing.request.diskReservationMiB)
                    continue
                }
                val outcomes = isolationOutcomes(path, intent.bundleSha256).filter { it.passed }.toMutableList()
                if (base == BASE && existing.members.size == 1 &&
                    existing.members.single().spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2) {
                    val terminal = RuntimeQuadletCapacityTerminal.read(path, existing, intent.bundleSha256)
                    val failedStage = RuntimeQuadletCapacityTerminal.failedStage(path, existing, intent.bundleSha256)
                    val separate = RuntimeQuadletTerminalDisposition.read(path,existing,intent.bundleSha256)
                    require(listOfNotNull(terminal,failedStage,separate).size <= 1) {
                        "Conflicting Quadlet original and separate terminal observations"
                    }
                    val observed = terminal?.let { it.fenceId to it.stoppedCids } ?:
                        failedStage ?: separate?.let { it.fenceId to it.originalCids }
                    if (observed != null) {
                        val member = existing.members.single().spec.name
                        quadletTerminalCids[member] = observed.second
                        if (separate != null) separatelyDisposedMembers += member
                        outcomes += GenerationOutcome(if (separate != null)
                            "quadlet-separate-physical-terminal-disposition" else "quadlet-capacity-observation",
                            intent.bundleSha256, true, fences = mapOf(member to observed.first))
                        // A separate physical disposition releases only capacity after
                        // fresh locked readback; it is NEVER an original serve/stop ACK.
                    }
                }
                if (outcomes.isNotEmpty()) {
                    val (sealed, specs) = load(existing.request.id, intent.bundleSha256, checkLiveInputs = false)
                    retired += Triple(sealed, specs, outcomes)
                    continue
                }
                reservedMemory = Math.addExact(reservedMemory, existing.memoryReservationMiB)
                reservedDisk = Math.addExact(reservedDisk, existing.request.diskReservationMiB)
            }
        }
        for (old in retainedPartialInstalled) {
            PrivateDeployment.withOrderedNativeLocks(listOf(old.members.single().spec.name),runtimeBase) {
                val record=base.resolve(old.request.id).resolve("partial-disabled-quadlet-install-umask-v1.disposition.json")
                val historical=ActivationInput(record.toString(),
                    ReleaseLocks.sha256(ReleasePrivateFiles.read(record,262144)))
                val current=base.resolve(Q74ImportedImageInstalledUnitTerminal.generation)
                    .resolve("q07-after-q74-disabled-generator-reload-v1.disposition.json")
                val pin=ActivationInput(current.toString(),
                    ReleaseLocks.sha256(ReleasePrivateFiles.read(current,262144)))
                require(Q07PartialInstalledUnitTerminal.verify(historical).bundleSha256==
                    Q07PartialInstalledUnitTerminal.bundleSha)
                Q07AfterQ74ReloadReadback.verifyLive(old,pin)
            }
        }
        for (old in retainedUncertainImports) {
            PrivateDeployment.withOrderedNativeLocks(listOf(old.members.single().spec.name),runtimeBase) {
                val physical=when(old.request.id) {
                    Q74ImportedImageInstalledUnitTerminal.generation -> {
                        val record=base.resolve(old.request.id)
                            .resolve("imported-image-installed-disabled-units-uncertain-prepare-v1.disposition.json")
                        Q74ImportedImageInstalledUnitTerminal.verifyLive(old,ActivationInput(
                            record.toString(),ReleaseLocks.sha256(ReleasePrivateFiles.read(record,262144))))
                            .graphAllocatedBytes
                    }
                    Q9bColdPreparedUninstalledTerminal.generation -> {
                        val record=base.resolve(old.request.id)
                            .resolve("cold-three-lane-prepare-uninstalled-stage-v1.disposition.json")
                        Q9bColdPreparedUninstalledTerminal.verifyLive(old,ActivationInput(
                            record.toString(),ReleaseLocks.sha256(ReleasePrivateFiles.read(record,1048576))))
                            .graphAllocatedBytes
                    }
                    Q273UncertainManagedImportTerminal.generation ->
                        Q273UncertainManagedImportTerminal.verifyLiveInactive(old)
                    else -> ManagedUncertainImageImportTerminal.verifyLiveInactive(old)
                }
                require(physical>=4294967296L &&
                    Math.multiplyExact(old.request.diskReservationMiB,1048576L)>=physical)
            }
        }
        if (retired.isNotEmpty() && base != BASE) {
            // Isolated unit fixtures inject a fake backend, not the real Podman store.
            // Preserve their per-resource audit contract; production below uses the
            // bounded native census and still checks every original fence.
            for ((sealed, specs, outcomes) in retired) {
                val runtime = backend(sealed)
                val audits = specs.map { runtime.audit(it, false) }
                require(outcomes.any { result -> result.fences.keys == specs.map { it.name }.toSet() && audits.all { audit ->
                    audit.maintenanceId == result.fences[audit.name] && audit.maintenanceId != null &&
                        audit.statuses.none { it.state in setOf("running", "paused", "restarting") }
                } }) { "Isolation evidence is stale; reservation cannot be released" }
            }
        } else if (retired.isNotEmpty()) {
            val members = retired.flatMap { it.second.map(PrivateDeploymentSpec::name) }
            // Acquire every retired member's native locks in order before a single
            // per-store census. No current target lock is held at this boundary.
            PrivateDeployment.withOrderedNativeLocks(members, runtimeBase) {
                val census = retiredCensus
                val stores = retired.map { it.first.request.store }.distinct()
                    .associateWith(census::snapshot)
                val ownership = retired.flatMap { (sealed, specs, _) ->
                    val pins = sealed.members.associateBy { it.spec.name }
                    specs.map { spec -> sealed.request.store to RuntimeCapacityCensus.Member(
                        spec, requireNotNull(pins[spec.name]).runtimeFingerprint) }
                }.groupBy({ it.first }, { it.second })
                require(stores.all { (store, observed) ->
                    census.quiescent(ownership.getValue(store), observed) &&
                        quadletTerminalCids.all { (member, cids) ->
                            val owner = ownership[store]?.singleOrNull { it.spec.name == member }
                            owner == null || RuntimeQuadletCapacityTerminal.matchesOriginalCids(member, cids, observed) &&
                                (member !in separatelyDisposedMembers || observed.filter {
                                    it.member == member || it.name.startsWith("p0v3-live-$member-")
                                }.all { it.state == "exited" })
                        }
                }) { "Native namespace, label, exact original CID or process state disagrees with retired capacity evidence" }
                for ((sealed, specs, outcomes) in retired) {
                    if (outcomes.any { it.action == "quadlet-separate-physical-terminal-disposition" }) {
                        val generationRoot=base.resolve(sealed.request.id)
                        val evidence=RuntimeQuadletTerminalDisposition.read(generationRoot,sealed,
                            ReleaseLocks.sha256(data(generationRoot.resolve("bundle.json"))))
                        RuntimeQuadletTerminalDisposition.requireCurrentUnits(generationRoot,sealed,requireNotNull(evidence))
                    }
                    val pins = sealed.members.associateBy { it.spec.name }
                    require(outcomes.any { result ->
                        result.fences.keys == specs.map { it.name }.toSet() && specs.all { spec ->
                            val pin = pins[spec.name] ?: return@all false
                            val fence = RuntimeMaintenance.read(runtimeBase.resolve(spec.name), pin.runtimeFingerprint)
                            fence != null && fence.id == result.fences[spec.name]
                        }
                    }) { "Isolation evidence is stale; reservation cannot be released" }
                }
            }
        }
        if (base==BASE && bundle.request.store==RuntimeStore.CANONICAL_V2) {
            // The q07 historical whole-store snapshot is intentionally NOT a
            // perpetual empty-store assertion. A later successor may own CIDs,
            // but every current canonical CID must have an exact selected sealed
            // owner. Unknown/foreign resources never disappear from capacity.
            val selected=selectedNative.toMutableList()
            if (selected.none { it.spec.name in bundle.members.map { pin -> pin.spec.name } })
                selected+=bundle.members.map { RuntimeCapacityCensus.Member(it.spec,it.runtimeFingerprint) }
            require(selectedNativeContainers(selected,retiredCensus.snapshot(bundle.request.store))) {
                "Dedicated canonical native store contains an unselected or foreign-owned process"
            }
        }
        // Runtime apply is serial and topological. Do not add every completed initializer to the
        // serving peak, but keep historical sealed reservation bytes and conservative reservations
        // for other active/uncertain generations unchanged. Import still reserves startup capacity.
        val resources = GenerationCapacityPlanner.plan(bundle.members.map { it.spec }, bundle.request.diskReservationMiB,
            bundle.request.workingBudget)
        require(!resources.incrementalFirstStart ||
            (bundle.recoverySourceKopia == null && bundle.recoverySourceArchiveSha256 == null &&
                bundle.ownedUpdate == null)) {
            "Provisional original first-start budget cannot authorize RESTORE or update overlap"
        }
        val phase = GenerationCapacityPlanner.phase(resources, GenerationPhase.INSTALL,
            work = GenerationResources(Math.addExact(workers * 1024L, GenerationManagedComponents.memoryReservationMiB(bundle.request)),
                0, workers.toLong()),
            retained = GenerationResources(reservedMemory, reservedDisk, 0),
            memoryHeadroomMiB = bundle.request.memoryHeadroomMiB, diskHeadroomMiB = bundle.request.diskHeadroomMiB)
        GenerationCapacityPlanner.admit(phase, measured.availableMemoryMiB, measured.usableDiskMiB, measured.availableRuntimeLocks)
    }
    /** Imports only the compiled foundation/SQL-cache cohort into new namespaces. Leaves every target fenced and stopped. */
    fun restoreFoundation(inventory: AcquiredInventory, source: String, sourceBundle: String, captureId: String, target: String,
        custody: Path = Path.of("/mnt/media/p0-v3/generation-custody")): GenerationOutcome =
        restoreCold(inventory, source, sourceBundle, captureId, target, custody, ColdRestoreCohort.FOUNDATION)

    fun restoreApplications(inventory: AcquiredInventory, source: String, sourceBundle: String, captureId: String, target: String,
        custody: Path = Path.of("/mnt/media/p0-v3/generation-custody")): GenerationOutcome =
        restoreCold(inventory, source, sourceBundle, captureId, target, custody, ColdRestoreCohort.APPLICATIONS)

    fun restoreCanonicalCore(inventory: AcquiredInventory, source: String, sourceBundle: String, captureId: String, target: String,
        custody: Path = Path.of("/mnt/media/p0-v3/generation-custody")): GenerationOutcome =
        restoreCold(inventory, source, sourceBundle, captureId, target, custody, ColdRestoreCohort.CANONICAL_CORE)

    private fun restoreCold(inventory: AcquiredInventory, source: String, sourceBundle: String, captureId: String, target: String,
        custody: Path, cohort: ColdRestoreCohort, kopia: GenerationSnapshotStore? = null,
        targetStore: RuntimeStore = RuntimeStore.LEGACY): GenerationOutcome = mutating {
        require(id.matches(target) && captureId.matches(Regex("cap-[a-f0-9]{12}")))
        val (original, _) = load(source, sourceBundle, checkLiveInputs = false)
        val captureRoot = base.resolve(source).resolve("${if (kopia == null) "captures" else "kopia-captures"}/$captureId"); directory(captureRoot)
        val archive = captureRoot.resolve("state.cap"); val key = custody.resolve(if (kopia == null) "$captureId.key" else "$source.env")
        val verified: CapsuleVerification?
        val snapshot: KopiaSnapshotReceipt?
        if (kopia == null) {
            val prior = json.decodeFromString<GenerationCaptureOutcome>(data(captureRoot.resolve("capture.result.json")).decodeToString())
            require(prior.passed && prior.id == captureId && prior.bundleSha256 == sourceBundle)
            verified = RecoveryCapsule.verify(archive, key, captureId, source, sourceBundle)
            require(verified == prior.verification) { "Capture differs from retained verification" }
            snapshot = null
        } else {
            val prior = json.decodeFromString<KopiaCaptureOutcome>(data(captureRoot.resolve("capture.result.json")).decodeToString())
            snapshot = requireNotNull(prior.snapshot)
            require(prior.passed && prior.id == captureId && prior.bundleSha256 == sourceBundle && snapshot.id == captureId &&
                snapshot.generation == source && snapshot.bundleSha256 == sourceBundle) { "Kopia capture binding mismatch" }
            KopiaGenerationStore.validate(snapshot)
            verified = null
        }
        val stateHash = verified?.archiveSha256 ?: KopiaGenerationStore.receiptHash(requireNotNull(snapshot))
        val ciGrant = (original.request.forgejoCi ?: original.request.recoveredForgejoCiTarget)?.let { sourcePlan ->
            require(kopia != null && cohort == ColdRestoreCohort.WHOLE_RELEASE &&
                targetStore == RuntimeStore.CANONICAL_V2) { "CI requires complete private Kopia recovery" }
            val grant = json.decodeFromString<ForgejoCiRecoveryGrant>(privateInput(
                ForgejoCiRecoveryGrant.path(target)).decodeToString(throwOnInvalidSequence = true))
            grant.validate(sourcePlan, target)
            val registered = json.decodeFromString<ForgejoCiRegistrationResult>(data(base.resolve(source)
                .resolve("ci/registration.result.json")).decodeToString(throwOnInvalidSequence = true))
            require(grant.sourceBundleSha256 == sourceBundle && grant.originalRunnerId == registered.runnerId)
            for (input in listOf(grant.managementToken, grant.newRegistrationToken)) {
                val bytes = privateInput(Path.of(input.path))
                require(bytes.size in 20..4096 && ReleaseLocks.sha256(bytes) == input.sha256)
                bytes.fill(0)
            }
            grant
        }
        // A managed plan requires the authenticated ORIGINAL manifest embedded in the
        // Kopia payload before a target plan can be purely compiled. Publish the fixed
        // import reference and scratch budget BEFORE this repository read, not a dummy
        // target bundle or an invented fresh identity from the source home.
        val managedPrecompile = original.request.managedLanes != null
        val root = base.resolve(target)
        val recovered = root.resolve("recovered")
        val earlyChecked: RecoveredGeneration? = if (managedPrecompile) {
            require(kopia != null && snapshot != null && cohort == ColdRestoreCohort.WHOLE_RELEASE &&
                targetStore == RuntimeStore.CANONICAL_V2 && !Files.exists(root, NOFOLLOW_LINKS))
            val capacity = capacity(RuntimeStore.CANONICAL_V2)
            require(capacity.availableMemoryMiB >= original.memoryReservationMiB +
                original.request.memoryHeadroomMiB + 2048 && capacity.usableDiskMiB >=
                Math.addExact(original.request.diskHeadroomMiB,
                    Math.addExact(Math.multiplyExact(3L, original.request.diskReservationMiB), 512L))) {
                "Managed cold projection and import budget must precede its first repository effect"
            }
            admitRecoveryScratch(original.request, capacity, 4)
            RuntimeLockBudget.requireAvailable(capacity.availableRuntimeLocks, workers = 3)
            RecoveryReferenceOperations.protect(base, snapshot, "import", target)
            Files.createDirectory(root, PosixFilePermissions.asFileAttribute(privateDir))
            FileChannel.open(base, READ).use { it.force(true) }
            save(root.resolve("managed-precompile.intent.json"), json.encodeToString(snapshot))
            kopia.restore(base.resolve(source).resolve("kopia-store/repository"), key, root, snapshot, recovered)
            GenerationRecovery.validateKopia(recovered, snapshot).also { require(it.bundle == original) }
        } else null
        val managedSourceManifest = earlyChecked?.let { data(recovered.resolve("managed/source-manifest.toml")) }
        val compiled = FoundationRestore.bundle(original, inventory, target, stateHash, cohort, targetStore,
            managedSourceManifest, original.request.managedLanes?.native?.imageArchive, ciRecoveryGrant = ciGrant)
        val bundle = if (snapshot == null) compiled else compiled.copy(recoverySourceArchiveSha256 = null, recoverySourceKopia = snapshot)
        directory(runtimeBase)
        for (pin in bundle.members) require(!Files.exists(runtimeBase.resolve(pin.spec.name), NOFOLLOW_LINKS) &&
            !Files.exists(runtimeBase.resolve("${pin.spec.name}.json"), NOFOLLOW_LINKS)) { "Restore requires fresh input namespaces" }
        val runtime = backend(bundle)
        val importer = runtime as? GenerationImportBackend ?: error("Native import backend unavailable")
        admit(bundle, workers = if (kopia == null) 0 else 2)
        if (earlyChecked == null) {
            Files.createDirectory(root, PosixFilePermissions.asFileAttribute(privateDir))
            FileChannel.open(base, READ).use { it.force(true) }
        } else directory(root)
        val text = json.encodeToString(bundle); val expected = ReleaseLocks.sha256(text.toByteArray())
        save(root.resolve("bundle.json"), text)
        save(root.resolve("stage.intent.json"), json.encodeToString(GenerationIntent("restore-import", expected)))
        save(root.resolve("recovery.source.json"), if (snapshot == null) json.encodeToString(requireNotNull(verified)) else json.encodeToString(snapshot))
        val fences = linkedMapOf<String, String>()
        fun failed(error: Exception): GenerationOutcome {
            var interrupted = Thread.interrupted() || error is InterruptedException
            val result = GenerationOutcome("restore-import", expected, false, error.javaClass.name, fences)
            var recordingFailure: Exception? = null
            fun retain(failure: Exception) {
                interrupted = Thread.interrupted() || failure is InterruptedException || interrupted
                if (recordingFailure == null) recordingFailure = failure else recordingFailure!!.addSuppressed(failure)
            }
            try {
                try { save(root.resolve("stage.result.json"), json.encodeToString(result)) }
                catch (failure: InterruptedException) { retain(failure) }
                catch (failure: Exception) { retain(failure) }
                // Independent immutable isolation intent/outcome: a failed result write must not skip cleanup.
                // Missing/changed inputs fail closed; never regenerate credentials just to make isolation pass.
                try { isolateLocked(target, expected) }
                catch (failure: InterruptedException) { retain(failure) }
                catch (failure: Exception) { retain(failure) }
                recordingFailure?.let { it.addSuppressed(error); throw it }
                return result
            } finally { if (interrupted) Thread.currentThread().interrupt() }
        }
        try {
            val checked = if (earlyChecked != null) earlyChecked else if (kopia == null) {
                RecoveryCapsule.extract(archive, key, captureId, source, sourceBundle, recovered)
                GenerationRecovery.validate(recovered, requireNotNull(verified))
            } else {
                RecoveryReferenceOperations.protect(base, requireNotNull(snapshot), "import", target)
                kopia.restore(base.resolve(source).resolve("kopia-store/repository"), key, root, snapshot, recovered)
                GenerationRecovery.validateKopia(recovered, snapshot)
            }
            require(checked.bundle == original)
            save(root.resolve("recovery.check.json"), json.encodeToString(checked.check))
            // Only the authenticated, hash-bound original capsule may supply bounded
            // controller/actor custody. Import before native member/volume allocation;
            // CREATE_NEW retains uncertainty on interruption, never reissues a grant.
            if (checked.manifest.controllerFiles.isNotEmpty()) {
                require(base == BASE && runtimeBase == PrivateDeployment.BASE && snapshot != null &&
                    targetStore == RuntimeStore.CANONICAL_V2)
                RecoveryControllerPayloads.restore(checked, root)
            }
            if (managedPrecompile) GenerationManagedComponents.importRecovered(original, bundle,
                checked.manifest, recovered, root)
            for (index in bundle.members.indices) {
                val pin = bundle.members[index]; val old = original.members[index]
                RuntimePreparation.prepare(pin.spec, runtimeBase) {
                    pin.inputHashes.mapValues { (file, _) ->
                        val bytes = data(recovered.resolve("${old.spec.name}/inputs/$file"))
                        require(ReleaseLocks.sha256(bytes) == pin.inputHashes.getValue(file))
                        bytes.decodeToString(throwOnInvalidSequence = true)
                    }
                }
                require(this.pin(pin.member).first == pin) { "Prepared restoration inputs differ from sealed definitions" }
            }
            bundle.members.forEach { runtime.audit(it.spec, true) } // All member/image audits before allocation.
            if (checked.manifest.credentialFiles.isNotEmpty()) {
                require(base == BASE && runtimeBase == PrivateDeployment.BASE && snapshot != null &&
                    targetStore == RuntimeStore.CANONICAL_V2)
                PrivateDeployment.withOrderedNativeLocks((original.members + bundle.members)
                    .map { it.spec.name }.distinct(), runtimeBase) {
                    requireNotNull(NativeCredentialRevision.importOriginal(original, bundle,
                        checked.manifest, recovered, root))
                }
            }
            for (index in bundle.members.indices) {
                val pin = bundle.members[index]; val old = original.members[index]
                save(root.resolve("${pin.spec.name}.import.intent.json"), json.encodeToString(GenerationIntent("import-member", expected)))
                val verification = root.resolve("verify-${pin.spec.name}")
                Files.createDirectory(verification, PosixFilePermissions.asFileAttribute(privateDir))
                FileChannel.open(root, READ).use { it.force(true) }
                val inputs = pin.spec.volumes.associate { it.id to recovered.resolve("${old.spec.name}/volumes/${it.id}.tar") }
                val expectedHashes = pin.spec.volumes.associate { volume ->
                    val name = "${old.spec.name}/volumes/${volume.id}.tar"
                    volume.id to (checked.manifest.volumes.singleOrNull { it.name == name }?.sha256
                        ?: checked.manifest.files.single { it.name == name }.sha256)
                }
                fences[pin.spec.name] = importer.importCold(pin.spec, inputs, stateHash, verification, expectedHashes).id
                save(root.resolve("${pin.spec.name}.import.result.json"), json.encodeToString(runtime.audit(pin.spec, false)))
            }
            val result = GenerationOutcome("restore-import", expected, true, fences = fences)
            save(root.resolve("stage.result.json"), json.encodeToString(result))
            result
        } catch (error: InterruptedException) { failed(error); throw error }
        catch (error: Exception) { failed(error) }
    }
    /** The only owned Planka update import. Read the PREPARED RAW inventory pins: decoding and
     * reserializing an AcquiredInventory is not evidence for the frozen inventory SHA. Restored
     * target state remains private and fenced; this does not adopt a site or recovery authority. */
    fun importOwnedUpdate(preparation: ReleaseUpdatePreparation, captureId: String, transactionId: String,
        custody: Path = Path.of("/mnt/media/p0-v3/kopia-custody"), store: GenerationSnapshotStore? = null): GenerationOutcome = mutating {
        val intent = preparation.intent
        preparation.validate(intent.source, intent.targetGeneration, base)
        require(captureId.matches(Regex("cap-[a-f0-9]{12}")) &&
            transactionId.matches(Regex("[a-z][a-z0-9-]{0,63}")))
        val oldBytes = ReleasePrivateFiles.read(Path.of(preparation.previousInventory.path))
        val newBytes = ReleasePrivateFiles.read(Path.of(preparation.candidateInventory.path))
        require(ReleaseLocks.sha256(oldBytes) == intent.previousInventorySha256 &&
            ReleaseLocks.sha256(newBytes) == intent.candidateInventorySha256)
        val (oldInventory, _) = OwnedReleaseUpdates.preflight(oldBytes, newBytes, intent)
        val (original, oldSpecs) = load(intent.source.id, intent.source.bundleSha256)
        require(original.ownedUpdate == null && original.recoverySourceKopia == null &&
            original.recoverySourceArchiveSha256 == null && original.ownership != null &&
            original.request.store == RuntimeStore.CANONICAL_V2 &&
            !Files.exists(base.resolve(intent.targetGeneration), NOFOLLOW_LINKS))
        val access = RuntimeBackupAccess(intent.source.id, captureId, intent.source.bundleSha256)
        val held = json.decodeFromString<GenerationHeldCapture>(data(base.resolve(intent.source.id)
            .resolve("backups/$captureId/held.json")).decodeToString()).also { it.validate() }
        val snapshot = held.snapshot
        require(held.access == access && snapshot.id == captureId &&
            snapshot.generation == intent.source.id && snapshot.bundleSha256 == intent.source.bundleSha256)
        val capture = json.decodeFromString<KopiaCaptureOutcome>(data(base.resolve(intent.source.id)
            .resolve("kopia-captures/$captureId/capture.result.json")).decodeToString())
        require(capture.passed && capture.snapshot == snapshot && capture.id == captureId &&
            capture.bundleSha256 == intent.source.bundleSha256)
        RecoveryReferences(base.resolve(intent.source.id).resolve("recovery-references"))
            .requireProtected("import", transactionId, snapshot)
        val oldRuntime = backend(original)
        oldSpecs.forEach { spec ->
            val audit = oldRuntime.audit(spec, false)
            require(audit.name == spec.name && audit.fingerprint == original.members.single {
                it.spec.name == spec.name }.runtimeFingerprint && audit.maintenanceId == held.fences[spec.name] &&
                audit.maintenanceId != null && audit.statuses.none { it.state in setOf("running", "paused", "restarting") }) {
                "Original update source must be natively held before target repository effects"
            }
        }
        val measured = capacity(RuntimeStore.CANONICAL_V2)
        RuntimeLockBudget.requireAvailable(measured.availableRuntimeLocks, workers = 3)
        require(measured.availableMemoryMiB >= original.memoryReservationMiB +
            original.request.memoryHeadroomMiB + 2048 && measured.usableDiskMiB >=
            Math.addExact(original.request.diskHeadroomMiB,
                Math.addExact(Math.multiplyExact(3L, original.request.diskReservationMiB), 512L))) {
            "Full owned cold import resource and scratch budget must be admitted before repository effects"
        }
        admitRecoveryScratch(original.request, measured, 4)
        val root = base.resolve(intent.targetGeneration)
        Files.createDirectory(root, PosixFilePermissions.asFileAttribute(privateDir))
        FileChannel.open(base, READ).use { it.force(true) }
        // A crash after this intent, even before bundle materialization, is NOT a retry slot.
        save(root.resolve("owned-import.intent.json"), json.encodeToString(preparation))
        val recovered = root.resolve("recovered")
        val repository = base.resolve(intent.source.id).resolve("kopia-store/repository")
        val kopia = store ?: KopiaGenerationStore.real(oldInventory, RuntimeStore.CANONICAL_V2)
        var expected: String? = null
        val fences = linkedMapOf<String, String>()
        try {
            kopia.restore(repository, custody.resolve("${intent.source.id}.env"), root, snapshot, recovered)
            val checked = GenerationRecovery.validateKopia(recovered, snapshot)
            require(checked.bundle == original)
            val managedManifest = if (original.request.managedLanes == null) null else
                data(recovered.resolve("managed/source-manifest.toml"))
            val bundle = OwnedReleaseUpdates.compile(original, oldBytes, newBytes, intent, snapshot, managedManifest)
            OwnedReleaseUpdates.validate(bundle)
            val text = json.encodeToString(bundle)
            val targetHash = ReleaseLocks.sha256(text.toByteArray())
            expected = targetHash
            require(bundle.request.id == intent.targetGeneration && bundle.members.all {
                it.spec.ingress == null && it.spec.nativeIngress == null &&
                    it.spec.processes.none(RuntimeProcess::oneShot) })
            admit(bundle, workers = 2)
            save(root.resolve("bundle.json"), text)
            save(root.resolve("stage.intent.json"), json.encodeToString(GenerationIntent("restore-import", targetHash)))
            save(root.resolve("recovery.source.json"), json.encodeToString(snapshot))
            save(root.resolve("recovery.check.json"), json.encodeToString(checked.check))
            // Owned succession still imports ONLY the protected original controller
            // payload at its authenticated target point, never a new actor issuance.
            if (checked.manifest.controllerFiles.isNotEmpty()) {
                require(base == BASE && runtimeBase == PrivateDeployment.BASE &&
                    bundle.request.store == RuntimeStore.CANONICAL_V2)
                RecoveryControllerPayloads.restore(checked, root)
            }
            save(root.resolve("ownership.intent.json"), json.encodeToString(requireNotNull(bundle.ownership)))
            val assembly = requireNotNull(bundle.ownership).assembly
            save(root.resolve("assembly.intent.json"), json.encodeToString(assembly))
            require(ReleaseLocks.sha256(data(root.resolve("assembly.intent.json"))) == bundle.assemblySha256)
            directory(runtimeBase)
            for (pin in bundle.members) require(!Files.exists(runtimeBase.resolve(pin.spec.name), NOFOLLOW_LINKS) &&
                !Files.exists(runtimeBase.resolve("${pin.spec.name}.json"), NOFOLLOW_LINKS))
            // Fixed managed state is imported as source data, never as old live identities.
            GenerationManagedComponents.importOwned(original, bundle, checked.manifest, recovered, root)
            for (index in bundle.members.indices) {
                val pin = bundle.members[index]; val old = original.members[index]
                RuntimePreparation.prepare(pin.spec, runtimeBase) {
                    pin.inputHashes.mapValues { (file, _) ->
                        val bytes = data(recovered.resolve("${old.spec.name}/inputs/$file"))
                        require(ReleaseLocks.sha256(bytes) == pin.inputHashes.getValue(file));
                        bytes.decodeToString(throwOnInvalidSequence = true)
                    }
                }
                require(this.pin(pin.member).first == pin)
            }
            save(root.resolve("assembly.result.json"), json.encodeToString(AssemblyPreparationOutcome(
                requireNotNull(bundle.assemblySha256), true, targetHash)))
            val runtime = backend(bundle)
            val importer = runtime as? GenerationImportBackend ?: error("Native owned import backend unavailable")
            bundle.members.forEach { runtime.audit(it.spec, true) }
            if (checked.manifest.credentialFiles.isNotEmpty()) {
                require(base == BASE && runtimeBase == PrivateDeployment.BASE)
                PrivateDeployment.withOrderedNativeLocks((original.members + bundle.members)
                    .map { it.spec.name }.distinct(), runtimeBase) {
                    requireNotNull(NativeCredentialRevision.importOriginal(original, bundle,
                        checked.manifest, recovered, root))
                }
            }
            val receiptHash = KopiaGenerationStore.receiptHash(snapshot)
            for (index in bundle.members.indices) {
                val pin = bundle.members[index]; val old = original.members[index]
                save(root.resolve("${pin.spec.name}.import.intent.json"), json.encodeToString(
                    GenerationIntent("import-member", targetHash)))
                val verify = root.resolve("verify-${pin.spec.name}")
                Files.createDirectory(verify, PosixFilePermissions.asFileAttribute(privateDir))
                val archives = pin.spec.volumes.associate { volume ->
                    volume.id to recovered.resolve("${old.spec.name}/volumes/${volume.id}.tar") }
                val hashes = pin.spec.volumes.associate { volume ->
                    val name = "${old.spec.name}/volumes/${volume.id}.tar"
                    volume.id to (checked.manifest.volumes.singleOrNull { it.name == name }?.sha256
                        ?: checked.manifest.files.single { it.name == name }.sha256) }
                fences[pin.spec.name] = importer.importCold(pin.spec, archives, receiptHash, verify, hashes).id
                save(root.resolve("${pin.spec.name}.import.result.json"), json.encodeToString(runtime.audit(pin.spec, false)))
            }
            val result = GenerationOutcome("restore-import", targetHash, true, fences = fences)
            save(root.resolve("stage.result.json"), json.encodeToString(result))
            result
        } catch (error: Exception) {
            val interrupted = Thread.interrupted() || error is InterruptedException
            try {
                expected?.let { digest ->
                    val result = GenerationOutcome("restore-import", digest, false, error.javaClass.name, fences)
                    try { save(root.resolve("stage.result.json"), json.encodeToString(result)) }
                    catch (record: Exception) { error.addSuppressed(record) }
                    try { isolateLocked(intent.targetGeneration, digest) }
                    catch (isolation: Exception) { error.addSuppressed(isolation) }
                }
                // An import that never sealed a target still has durable owned-import.intent,
                // a protected source receipt and no target runtime effects. Explicit typed
                // reconciliation, never an implicit no-target success, is required.
                throw error
            } finally { if (interrupted) Thread.currentThread().interrupt() }
        }
    }

    /** Start ONLY the original-data imported Postgres under its restore fence. No Planka
     * daemon, source identity, public listener or egress writer is permitted before migration. */
    fun prepareOwnedMigration(inventory: AcquiredInventory, generation: String, expected: String): GenerationOutcome = mutating {
        val (bundle, specs) = load(generation, expected)
        OwnedReleaseUpdates.validate(bundle)
        val root = base.resolve(generation)
        val preparation = json.decodeFromString<ReleaseUpdatePreparation>(data(root.resolve("owned-import.intent.json")).decodeToString())
        preparation.validate(preparation.intent.source, generation, base)
        val sourceBytes = ReleasePrivateFiles.read(Path.of(preparation.candidateInventory.path))
        require(ReleaseLocks.sha256(sourceBytes) == preparation.intent.candidateInventorySha256 &&
            json.decodeFromString<AcquiredInventory>(sourceBytes.decodeToString()) == inventory)
        val imported = json.decodeFromString<GenerationOutcome>(data(root.resolve("stage.result.json")).decodeToString())
        require(imported.action == "restore-import" && imported.passed && imported.failureType == null &&
            imported.bundleSha256 == expected && imported.fences.keys == specs.map { it.name }.toSet() &&
            bundle.ownedUpdate?.intent == preparation.intent)
        require(!Files.exists(root.resolve("owned-migration-prep.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("owned-migration-prep.result.json"), NOFOLLOW_LINKS)) {
            "Migration database startup already attempted; reconcile without replay"
        }
        val spec = specs.single { member -> member.processes.any { it.id == "planka" } }
        require(spec.processes.single { it.id == "postgres" }.dependencies.isEmpty() &&
            spec.processes.none { it.oneShot } && spec.ingress == null)
        val runtime = backend(bundle)
        val starter = runtime as? OwnedMigrationGenerationBackend ?: error("Native owned migration backend unavailable")
        specs.forEach { member ->
            val audit = runtime.audit(member, false)
            require(audit.fingerprint == bundle.members.single { it.spec.name == member.name }.runtimeFingerprint &&
                audit.maintenanceId == imported.fences[member.name] && audit.statuses.size == member.processes.size &&
                audit.statuses.all { it.state == "absent" && it.exitCode == null }) {
                "Owned target import not pristine and natively fenced"
            }
        }
        admit(bundle)
        save(root.resolve("owned-migration-prep.intent.json"), json.encodeToString(GenerationIntent("owned-migration-prep", expected)))
        try {
            val statuses = starter.startMigrationDatabase(spec, imported.fences.getValue(spec.name))
            require(statuses.single { it.id == "postgres" }.state == "running" &&
                statuses.filterNot { it.id == "postgres" }.all { it.state in setOf("absent", "configured", "created") })
            val audit = runtime.audit(spec, false)
            require(audit.maintenanceId == imported.fences.getValue(spec.name) && audit.statuses.single {
                it.id == "postgres" }.state == "running" &&
                audit.statuses.filterNot { it.id == "postgres" }.none { it.state == "running" })
            val result = GenerationOutcome("owned-migration-prep", expected, true, fences = imported.fences)
            save(root.resolve("owned-migration-prep.result.json"), json.encodeToString(result))
            result
        } catch (error: Exception) {
            val interrupted = Thread.interrupted() || error is InterruptedException
            try {
                val result = GenerationOutcome("owned-migration-prep", expected, false, error.javaClass.name,
                    imported.fences)
                try { save(root.resolve("owned-migration-prep.result.json"), json.encodeToString(result)) }
                catch (record: Exception) { error.addSuppressed(record) }
                try { isolateLocked(generation, expected) }
                catch (isolation: Exception) { error.addSuppressed(isolation) }
                throw error
            } finally { if (interrupted) Thread.currentThread().interrupt() }
        }
    }

    /** Explicit Planka-only owned startup AFTER native Knex and migration-role NOLOGIN readback.
     * Generic private recovered targets cannot enter this branch or gain site authority. */
    fun startOwnedUpdate(inventory: AcquiredInventory, generation: String, expected: String): GenerationOutcome = mutating {
        val (bundle, specs) = load(generation, expected)
        OwnedReleaseUpdates.validate(bundle)
        val root = base.resolve(generation)
        val preparation = json.decodeFromString<ReleaseUpdatePreparation>(data(root.resolve("owned-import.intent.json")).decodeToString())
        preparation.validate(preparation.intent.source, generation, base)
        val inventoryBytes = ReleasePrivateFiles.read(Path.of(preparation.candidateInventory.path))
        require(ReleaseLocks.sha256(inventoryBytes) == preparation.intent.candidateInventorySha256 &&
            json.decodeFromString<AcquiredInventory>(inventoryBytes.decodeToString()) == inventory)
        val imported = json.decodeFromString<GenerationOutcome>(data(root.resolve("stage.result.json")).decodeToString())
        val prepared = json.decodeFromString<GenerationOutcome>(data(root.resolve("owned-migration-prep.result.json")).decodeToString())
        val native = json.decodeFromString<PlankaMigrationResult>(data(root.resolve(
            "planka-migration/${preparation.migrationOperation}.result.json")).decodeToString())
        val requestBytes = data(root.resolve("planka-migration/pending.json"))
        val migration = json.decodeFromString<PlankaMigrationRequest>(requestBytes.decodeToString())
        val spec = specs.single { it.processes.any { p -> p.id == "planka" } }
        require(imported.action == "restore-import" && imported.passed && imported.bundleSha256 == expected &&
            prepared.action == "owned-migration-prep" && prepared.passed && prepared.bundleSha256 == expected &&
            imported.fences == prepared.fences && native.passed && native.migrationRoleRetired && native.failureType == null &&
            native.operation == preparation.migrationOperation && native.requestSha256 == ReleaseLocks.sha256(requestBytes) &&
            migration.operation == preparation.migrationOperation && migration.generation == generation &&
            migration.bundleSha256 == expected && migration.transition == preparation.intent.transition &&
            migration.snapshotId == requireNotNull(bundle.ownedUpdate).snapshot.id &&
            migration.fenceId == imported.fences.getValue(spec.name) &&
            migration.manifest.path == runtimeBase.resolve("${spec.name}.json").toString() &&
            migration.manifest.sha256 == bundle.members.single { it.spec.name == spec.name }.manifestSha256 &&
            ReleaseLocks.sha256(data(runtimeBase.resolve("${spec.name}.json"))) == migration.manifest.sha256 &&
            migration.image.reference == spec.processes.single { it.id == "planka" }.image &&
            migration.image.imageId == spec.processes.single { it.id == "planka" }.imageId &&
            specs.all { it.ingress == null && it.nativeIngress == null && it.processes.none(RuntimeProcess::oneShot) } &&
            !Files.exists(root.resolve("owned-start.intent.json"), NOFOLLOW_LINKS)) {
            "Native migration, role retirement or owned target startup already uncertain"
        }
        val runtime = backend(bundle)
        val starter = runtime as? GenerationRestoreStartupBackend ?: error("Native imported startup backend unavailable")
        val owned = runtime as? OwnedMigrationGenerationBackend ?: error("Native Planka startup backend unavailable")
        specs.forEach { member ->
            val audit = runtime.audit(member, false)
            require(audit.fingerprint == bundle.members.single { it.spec.name == member.name }.runtimeFingerprint &&
                audit.maintenanceId == imported.fences.getValue(member.name) &&
                if (member.name == spec.name) audit.statuses.single { it.id == "postgres" }.state == "running" &&
                    audit.statuses.filterNot { it.id == "postgres" }.none { it.state == "running" }
                else audit.statuses.all { it.state == "absent" })
        }
        admit(bundle)
        save(root.resolve("owned-start.intent.json"), json.encodeToString(GenerationIntent("owned-start", expected)))
        try {
            for (member in specs) {
                load(generation, expected)
                save(root.resolve("${member.name}.owned-start.intent.json"), json.encodeToString(
                    GenerationIntent("start-owned-member", expected)))
                val statuses = if (member.name == spec.name) owned.startOwnedAfterMigration(member,
                    imported.fences.getValue(member.name)) else starter.startImported(member, imported.fences.getValue(member.name))
                require(statuses.size == member.processes.size && member.processes.all { process ->
                    statuses.singleOrNull { it.id == process.id }?.state == "running" })
                requireRunning(member, runtime.audit(member, false))
                save(root.resolve("${member.name}.owned-start.result.json"), json.encodeToString(statuses))
            }
            if (bundle.request.managedLanes != null) requireNotNull(GenerationManagedComponents.startOwned(bundle, root)) {
                "Managed owned candidate startup needs native broker, identity and revision result"
            }
            val result = GenerationOutcome("owned-start", expected, true)
            save(root.resolve("owned-start.result.json"), json.encodeToString(result))
            result
        } catch (error: Exception) {
            val interrupted = Thread.interrupted() || error is InterruptedException
            try {
                try { save(root.resolve("owned-start.result.json"), json.encodeToString(
                    GenerationOutcome("owned-start", expected, false, error.javaClass.name))) }
                catch (record: Exception) { error.addSuppressed(record) }
                try { isolateLocked(generation, expected) }
                catch (isolation: Exception) { error.addSuppressed(isolation) }
                throw error
            } finally { if (interrupted) Thread.currentThread().interrupt() }
        }
    }

    /** Starts a complete, private Kopia import once. This does not confer site or promotion authority.
     * All cohort audits and capacity admission precede the first fence release. The native member
     * actuator holds its runtime lock across exact import checks, fence release and daemon startup. */
    fun startRestored(inventory: AcquiredInventory, generation: String, expected: String,
        managed: ManagedSavedRestorePlan? = null): GenerationOutcome = mutating {
        val (bundle, specs) = backupSource(inventory, generation, expected)
        require(bundle.request.recoveredForgejoCi == null ||
            bundle.request.recoveredForgejoCiTarget != null && bundle.request.ciRecoveryGrant != null) {
            "Restored CI needs new target-scoped credential and original source custody"
        }
        require(bundle.recoverySourceKopia != null && bundle.ownedUpdate == null &&
            specs.all { it.ingress == null && it.nativeIngress == null && it.processes.none { p -> p.oneShot } }) {
            "Restricted restored startup requires a private initializer-free Kopia import"
        }
        val root = base.resolve(generation)
        if (managed != null) {
            val capture = requireNotNull(bundle.recoverySourceKopia)
            require(base == BASE && managed.targetGeneration == generation && managed.source.id == capture.generation &&
                managed.source.bundleSha256 == capture.bundleSha256 && managed.captureId == capture.id &&
                bundle.request.managedLanes != null &&
                Files.notExists(root.resolve("managed-start.intent.json"), NOFOLLOW_LINKS) &&
                Files.notExists(root.resolve("managed-start.result.json"), NOFOLLOW_LINKS)) {
                "Deferred managed startup lacks the exact private imported lane and original capture"
            }
        } else ManagedSavedRestoreCaseProjection.requireDeferred(root, null, ReleaseGeneration(generation, expected))
        val intent = root.resolve("restore-start.intent.json")
        require(!Files.exists(intent, NOFOLLOW_LINKS)) { "Restored startup already attempted; reconcile, never replay" }
        val imported = json.decodeFromString<GenerationOutcome>(data(root.resolve("stage.result.json")).decodeToString())
        val runtime = backend(bundle)
        val starter = runtime as? GenerationRestoreStartupBackend ?: error("Native imported startup backend unavailable")
        specs.forEach { spec ->
            val audit = runtime.audit(spec, false)
            require(audit.name == spec.name && audit.fingerprint == bundle.members.single { it.spec.name == spec.name }.runtimeFingerprint &&
                audit.maintenanceId == imported.fences.getValue(spec.name) && audit.statuses.size == spec.processes.size &&
                audit.statuses.map { it.id }.toSet() == spec.processes.map { it.id }.toSet() &&
                audit.statuses.all { it.state == "absent" && it.exitCode == null }) { "Imported target is not pristine and fenced" }
        }
        admit(bundle)
        save(intent, json.encodeToString(GenerationIntent("restore-start", expected)))
        try {
            if (managed != null) ManagedSavedRestoreCaseProjection.recordDeferred(root, managed, ReleaseGeneration(generation, expected))
            bundle.request.recoveredForgejoCiTarget?.let { targetPlan ->
                ForgejoCiSourcePlan.prepare(root, targetPlan)
                ForgejoCiNativeSourceAdmission.check(targetPlan, root)
                ForgejoCiNativeAccountOwner.provision()
                ForgejoCiNativeSourceAdmission.requirePristineAccountNamespace(targetPlan)
                ForgejoCiNativeRecovery.revoke(bundle, root)
            }
            specs.forEach { spec ->
                load(generation, expected)
                save(root.resolve("${spec.name}.restore-start.intent.json"), json.encodeToString(GenerationIntent("start-imported-member", expected)))
                val statuses = starter.startImported(spec, imported.fences.getValue(spec.name))
                require(statuses.size == spec.processes.size && spec.processes.all { process ->
                    statuses.singleOrNull { it.id == process.id }?.state == "running"
                }) { "Restored member readiness incomplete" }
                requireRunning(spec, runtime.audit(spec, false))
                save(root.resolve("${spec.name}.restore-start.result.json"), json.encodeToString(statuses))
            }
            if (managed == null && bundle.request.managedLanes != null)
                requireNotNull(GenerationManagedComponents.startRecovered(bundle, root)) {
                    "Ordinary private managed RESTORE needs native lanes and fresh identity result"
                }
            if (bundle.request.recoveredForgejoCiTarget != null) ForgejoCiNativeSystemd.start(bundle, root, recovered = true)
            val result = GenerationOutcome("restore-start", expected, true)
            save(root.resolve("restore-start.result.json"), json.encodeToString(result))
            result
        } catch (error: Exception) {
            var interrupted = Thread.interrupted() || error is InterruptedException
            val result = GenerationOutcome("restore-start", expected, false, error.javaClass.name)
            var recordingFailure: Exception? = null
            fun retain(failure: Exception) {
                interrupted = Thread.interrupted() || failure is InterruptedException || interrupted
                if (recordingFailure == null) recordingFailure = failure else recordingFailure!!.addSuppressed(failure)
            }
            try {
                try { save(root.resolve("restore-start.result.json"), json.encodeToString(result)) } catch (failure: Exception) { retain(failure) }
                // A missing result must not skip stop/fence of members already started.
                try { isolateLocked(generation, expected) } catch (failure: Exception) { retain(failure) }
                recordingFailure?.let { it.addSuppressed(error); throw it }
                if (interrupted) throw error
                result
            } finally { if (interrupted) Thread.currentThread().interrupt() }
        }
    }

    fun stage(generation: String, expected: String, disposableEnrollment: String? = null): GenerationOutcome = mutating {
        require(portableInstall == null) { "Portable START cannot use the direct backend" }
        val disposable = base == BASE && DisposableTestAdmission.enrolled(generation)
        require(disposable == (disposableEnrollment != null)) {
            "Enrolled disposable generation must use its original test owner; retained generations are unchanged"
        }
        val (bundle, specs) = load(generation, expected)
        require(bundle.recoverySourceArchiveSha256 == null && bundle.recoverySourceKopia == null) { "Restore generations cannot run clean-install staging" }
        require(bundle.ownedUpdate == null) { "Update generations cannot run clean-install staging" }
        val root = base.resolve(generation)
        require(!Files.exists(root.resolve("stage.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("isolate.intent.json"), NOFOLLOW_LINKS)) { "Generation already attempted; reconcile, do not replay" }
        val runtime = backend(bundle)
        // Audit every member/image before the FIRST process or resource creation.
        specs.forEach { runtime.audit(it, true) }
        bundle.request.forgejoCi?.let { ForgejoCiNativeSourceAdmission.check(it, root) }
        admit(bundle)
        val testLedger = disposableEnrollment?.let {
            require(runtime is NativeGenerationBackend) { "No original disposable resource owner" }
            DisposableTestAdmission.select(bundle, expected, it)
        }
        save(root.resolve("stage.intent.json"), json.encodeToString(GenerationIntent("stage", expected)))
        try {
            bundle.request.forgejoCi?.let { ci ->
                ForgejoCiNativeAccountOwner.provision()
                ForgejoCiNativeSourceAdmission.requirePristineAccountNamespace(ci)
            }
            for (spec in specs) {
                load(generation, expected) // Immutable member manifests are also checked between effects.
                save(root.resolve("${spec.name}.stage.intent.json"), json.encodeToString(GenerationIntent("stage-member", expected)))
                val result = if (testLedger == null) runtime.apply(spec)
                    else (runtime as NativeGenerationBackend).applyDisposable(spec, testLedger)
                require(spec.processes.all { process -> result.singleOrNull { it.id == process.id }?.let {
                    if (process.oneShot) it.state in setOf("completed", "exited") && it.exitCode == 0 else it.state == "running"
                } == true }) { "Generation member not ready" }
                save(root.resolve("${spec.name}.stage.result.json"), json.encodeToString(result))
            }
            if (bundle.members.any { pin -> pin.spec.processes.any { it.id == "mastodon-rss-feature" } }) {
                FreshRssFeatureCustody.adopt(bundle, root)
            }
            if (bundle.request.forgejoCi != null) {
                ForgejoCiNativeSystemd.start(bundle, root)
            }
            val result = GenerationOutcome("stage", expected, true)
            save(root.resolve("stage.result.json"), json.encodeToString(result))
            result
        } catch (interrupted: InterruptedException) {
            stageFailure(generation, expected, interrupted)
            throw interrupted
        } catch (failure: Exception) {
            stageFailure(generation, expected, failure)
        }
    }
    private fun stageFailure(generation: String, expected: String, failure: Exception): GenerationOutcome {
        val interrupted = Thread.interrupted() || failure is InterruptedException
        try {
            val result = GenerationOutcome("stage", expected, false, failure.javaClass.name)
            save(base.resolve(generation).resolve("stage.result.json"), json.encodeToString(result))
            // Isolation has its own intent and retained result. Never release any fence on failure.
            isolateLocked(generation, expected)
            if (interrupted) throw failure
            return result
        } finally { if (interrupted) Thread.currentThread().interrupt() }
    }
    private fun isolationOutcomes(root: Path, expected: String): List<GenerationOutcome> {
        val paths = Files.list(root).use { files -> files.filter {
            it.fileName.toString() == "isolate.result.json" ||
                (it.fileName.toString().startsWith("isolate-reconcile-") && it.fileName.toString().endsWith(".result.json"))
        }.limit(130).toList() }
        require(paths.size <= 129) { "Isolation reconciliation bound reached" }
        return paths.map { path ->
            val stem = path.fileName.toString().removeSuffix(".result.json")
            require(stem == "isolate" || stem.matches(Regex("isolate-reconcile-r-[a-f0-9]{12}"))) { "Invalid isolation record" }
            val intent = json.decodeFromString<GenerationIntent>(data(root.resolve("$stem.intent.json")).decodeToString())
            val result = json.decodeFromString<GenerationOutcome>(data(path).decodeToString())
            require(result.bundleSha256 == expected && intent.bundleSha256 == expected && result.action == intent.action &&
                result.priorIntentSha256 == intent.priorIntentSha256 &&
                if (stem == "isolate") result.action == "isolate" && intent.priorIntentSha256 == null
                else result.action == "reconcile-isolation" && intent.priorIntentSha256 ==
                    ReleaseLocks.sha256(data(root.resolve("isolate.intent.json")))) { "Foreign isolation result" }
            result
        }
    }
    private fun isolateLocked(generation: String, expected: String, reconciliationId: String? = null,
        priorIntent: String? = null, runtimeOverride: GenerationBackend? = null): GenerationOutcome {
        // Sealed definitions permit stopping other members even if a live manifest has drifted.
        // Each runtime still checks actual input fingerprints and ownership under its own lock.
        val (bundle, specs) = load(generation, expected, checkLiveInputs = false)
        val root = base.resolve(generation)
        val stem = if (reconciliationId == null) "isolate" else "isolate-reconcile-$reconciliationId"
        val action = if (reconciliationId == null) "isolate" else "reconcile-isolation"
        if (reconciliationId != null) {
            require(reconciliationId.matches(Regex("r-[a-f0-9]{12}")) && priorIntent != null && hash.matches(priorIntent)) { "Invalid reconciliation identity" }
            val original = data(root.resolve("isolate.intent.json"))
            val intent = json.decodeFromString<GenerationIntent>(original.decodeToString())
            require(ReleaseLocks.sha256(original) == priorIntent && intent.action == "isolate" &&
                intent.bundleSha256 == expected && intent.priorIntentSha256 == null) { "Isolation predecessor mismatch" }
            isolationOutcomes(root, expected) // Corrupt history cannot be bypassed with another action ID.
        }
        save(root.resolve("$stem.intent.json"), json.encodeToString(GenerationIntent(action, expected, priorIntent)))
        val runtime = runtimeOverride ?: backend(bundle)
        val fences = linkedMapOf<String, String>()
        var failure: Exception? = null
        var interrupted = false
        try {
            try { ForgejoCiNativeSystemd.stopIfOwned(bundle, root) }
            catch (error: InterruptedException) {
                Thread.interrupted(); interrupted = true; failure = failure ?: error
            } catch (error: Exception) {
                interrupted = Thread.interrupted() || interrupted
                failure = failure ?: error
            }
            for (spec in specs.asReversed()) try {
                fences[spec.name] = runtime.isolate(spec)
            } catch (error: InterruptedException) {
                Thread.interrupted(); interrupted = true; failure = failure ?: error
            } catch (error: Exception) {
                interrupted = Thread.interrupted() || interrupted
                failure = failure ?: error
            }
            val result = GenerationOutcome(action, expected, failure == null, failure?.javaClass?.name, fences, priorIntent)
            save(root.resolve("$stem.result.json"), json.encodeToString(result))
            if (interrupted) throw InterruptedException("Generation isolation interrupted; outcomes retained")
            return result
        } finally { if (interrupted) Thread.currentThread().interrupt() }
    }
    fun restoreKopiaCanonicalCore(inventory: AcquiredInventory, source: String, sourceBundle: String, captureId: String, target: String,
        custody: Path = Path.of("/mnt/media/p0-v3/kopia-custody"), store: GenerationSnapshotStore? = null,
        targetStore: RuntimeStore = RuntimeStore.LEGACY): GenerationOutcome =
        restoreCold(inventory, source, sourceBundle, captureId, target, custody, ColdRestoreCohort.CANONICAL_CORE,
            store ?: KopiaGenerationStore.real(inventory, targetStore), targetStore)

    fun restoreKopiaWholeRelease(inventory: AcquiredInventory, source: String, sourceBundle: String, captureId: String, target: String,
        custody: Path = Path.of("/mnt/media/p0-v3/kopia-custody"), store: GenerationSnapshotStore? = null,
        targetStore: RuntimeStore = RuntimeStore.CANONICAL_V2): GenerationOutcome =
        restoreCold(inventory, source, sourceBundle, captureId, target, custody, ColdRestoreCohort.WHOLE_RELEASE,
            store ?: KopiaGenerationStore.real(inventory, targetStore), targetStore)

    fun retainKopia(inventory: AcquiredInventory, generation: String, expected: String, operation: String): KopiaRetentionResult = mutating {
        val bundle = load(generation, expected, checkLiveInputs = false).first
        val measured = capacity(bundle.request.store)
        RuntimeLockBudget.requireAvailable(measured.availableRuntimeLocks, workers = 1)
        require(measured.availableMemoryMiB >= bundle.request.memoryHeadroomMiB + 1024 &&
            measured.usableDiskMiB >= bundle.request.diskHeadroomMiB) { "Insufficient retention worker headroom" }
        RecoveryReferenceOperations.retain(base, inventory, generation, expected, operation)
    }

    private fun backupRuntime(bundle: GenerationBundle, access: RuntimeBackupAccess): BackupGenerationBackend =
        (backend(bundle) as? BackupGenerationFactory ?: error("Routine backup backend unavailable")).forBackup(access)
    private fun requireRunning(spec: PrivateDeploymentSpec, audit: RuntimeAudit) {
        require(audit.name == spec.name && audit.maintenanceId == null && spec.processes.all { p ->
            audit.statuses.singleOrNull { it.id == p.id }?.let {
                if (p.oneShot) it.state in setOf("completed", "exited") && it.exitCode == 0 else it.state == "running"
            } == true
        }) { "Routine backup requires a fully running unfenced cohort" }
    }
    /** Activation observation only: never promotes a recovery, replays jobs or releases a maintenance/backup fence. */
    fun checkActivationSource(deployment: ReleaseDeploymentBinding, candidate: kotlinx.serialization.json.JsonObject,
        imagePins: Set<Pair<String, String>>): List<CaddyUpstream> = locked {
        deployment.validate()
        val (bundle, specs) = load(deployment.generationId, deployment.bundleSha256)
        val identitySha256=ReleaseLocks.sha256(canonicalLocalCandidate(candidate))
        require(bundle.request.candidateSha256 == identitySha256 &&
            bundle.request.releaseCandidateSha256 == identitySha256 &&
            bundle.ownership?.assembly?.request?.quadletControllerSha256 != identitySha256 &&
            bundle.request.store == RuntimeStore.CANONICAL_V2 && bundle.recoverySourceArchiveSha256 == null && bundle.recoverySourceKopia == null)
        bundle.ownedUpdate?.let { owned ->
            OwnedReleaseUpdates.validate(bundle)
            val source = OwnedReleaseUpdates.original(owned)
            val held = json.decodeFromString<GenerationHeldCapture>(data(base.resolve(source.request.id)
                .resolve("backups/${owned.snapshot.id}/held.json")).decodeToString()).also { it.validate() }
            require(held.snapshot == owned.snapshot && held.access.generation == source.request.id &&
                held.access.bundleSha256 == owned.intent.source.bundleSha256)
            val originalRuntime = backend(source)
            source.members.forEach { pin ->
                val observed = originalRuntime.audit(pin.spec, false)
                require(observed.fingerprint == pin.runtimeFingerprint &&
                    observed.maintenanceId == held.fences[pin.member.name] &&
                    observed.statuses.none { it.state in setOf("running", "paused", "restarting") }) {
                    "Original Planka update source can still write: activation forbidden"
                }
            }
        }
        require(imagePins.isNotEmpty() && specs.flatMap { it.processes }.all { (it.image to it.imageId) in imagePins }) {
            "Runtime image differs from frozen artifact closure"
        }
        val owned = requireNotNull(bundle.ownership) { "Activation requires original site ownership, not recovery lineage" }
        val capabilities = owned.assembly.members.flatMap { it.primaryCapabilities }
        require(capabilities.size == capabilities.distinct().size && capabilities.toSet() ==
            ProductSelection.bundled().products.toSet() + setOf("openbao", "keykeeper", "worklane", "tuios", "pi")) { "Complete canonical activation cohort required" }
        val root = base.resolve(bundle.request.id)
        require(!Files.exists(root.resolve("isolate.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("kopia-store/snapshot.pending.json"), NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("kopia-store/retention.pending.json"), NOFOLLOW_LINKS)) { "Retired or uncertain activation source" }
        completedCaptureSource(bundle, deployment.bundleSha256, allowRecovered = false)
        val backups = root.resolve("backups")
        if (Files.exists(backups, NOFOLLOW_LINKS)) {
            directory(backups)
            val attempts = Files.list(backups).use { it.limit(129).toList() }
            require(attempts.size <= 128)
            for (attempt in attempts) {
                directory(attempt)
                val result = json.decodeFromString<GenerationBackupOutcome>(data(attempt.resolve("result.json")).decodeToString())
                require(result.passed && result.sourceResumed && result.failureType == null && result.access.generation == bundle.request.id &&
                    result.access.bundleSha256 == deployment.bundleSha256) { "Uncertain backup blocks activation" }
            }
        }
        val runtime = backend(bundle)
        specs.forEach { spec ->
            require(!Files.exists(runtimeBase.resolve(spec.name).resolve("runtime.backup"), NOFOLLOW_LINKS)) { "Backup operation still owns source" }
            requireRunning(spec, runtime.audit(spec, false))
        }
        val caddyPin = bundle.members.single { pin -> pin.spec.processes.any { it.id == "caddy" } }
        val caddyProcess = caddyPin.spec.processes.single { it.id == "caddy" }
        owned.contract.routes.map { route ->
            val dial = "p0v3-live-${route.process.replace('/', '-')}:${route.port}"
            if (route.host == "notebooks.datamancy.net") {
                val hubPin = bundle.members.single { pin -> pin.spec.processes.any { it.id == "hub" } }
                val hubProcess = hubPin.spec.processes.single { it.id == "hub" }
                require(route.port == 8443 && route.process == "${hubPin.spec.name}/hub" &&
                    hubProcess.networks.contains("hub-web") && caddyProcess.networks.contains("hub-web") &&
                    hubProcess.files.singleOrNull { it.file == "jupyterhub-ca.pem" &&
                        it.target == "/run/secrets/hub-ca.pem" } != null &&
                    caddyProcess.files.singleOrNull { it.file == "hub-ca.pem" &&
                        it.target == "/run/secrets/hub-ca.pem" } != null &&
                    caddyPin.inputHashes["hub-ca.pem"] == hubPin.inputHashes["jupyterhub-ca.pem"]) {
                    "Hub native HTTPS requires an actual sealed Caddy CA input"
                }
                val ca = requireNotNull(caddyPin.inputHashes["hub-ca.pem"])
                require(ReleaseLocks.sha256(data(runtimeBase.resolve(caddyPin.spec.name)
                    .resolve("hub-ca.pem"))) == ca &&
                    ReleaseLocks.sha256(data(runtimeBase.resolve(hubPin.spec.name)
                        .resolve("jupyterhub-ca.pem"))) == ca) {
                    "Caddy native Hub trust must be the exact originally minted Hub CA"
                }
                CaddyUpstream(route.host, dial, tlsServerName = "hub",
                    trustedCaFile = "/run/secrets/hub-ca.pem", trustedCaSha256 = ca,
                    forwardOriginalHost = true)
            } else {
                require(route.port !in setOf(443, 8443)) {
                    "Every private native HTTPS upstream needs an exact sealed CA and SNI profile"
                }
                CaddyUpstream(route.host, dial)
            }
        }
    }

    /** Append one effective public Caddy certificate revision under the SAME generation/RSS
     * exclusion and native Caddy/LiveKit member locks as capture. The fixed one-use intent
     * precedes every native observation; uncertain adoption cannot be retried. */
    fun publishEffectivePublicCertificate(operation: String, generation: String, expected: String,
        host: String, approvedHosts: Set<String>, trust: ActivationInput,
        originalBundle: GenerationBundle? = null, originalManifest: CapsuleManifest? = null,
        recovered: Path? = null): ActivationInput = mutating {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE &&
            operation.matches(Regex("r-[a-f0-9]{12}")) && expected.matches(hash) &&
            host in approvedHosts && approvedHosts.isNotEmpty())
        val (bundle, specs) = load(generation, expected)
        val adoptingOriginal = originalBundle != null && originalManifest != null && recovered != null
        require((originalBundle == null && originalManifest == null && recovered == null) || adoptingOriginal)
        val owner = if (adoptingOriginal) requireNotNull(originalBundle?.ownership)
            else requireNotNull(bundle.ownership)
        require(approvedHosts == owner.approvedHosts &&
            (bundle.recoverySourceKopia == null || adoptingOriginal) &&
            (bundle.ownedUpdate == null || adoptingOriginal))
        if (adoptingOriginal && bundle.ownedUpdate != null) {
            val owned = requireNotNull(bundle.ownedUpdate)
            require(requireNotNull(originalManifest).id == owned.snapshot.id &&
                originalManifest.bundleSha256 == owned.snapshot.bundleSha256 &&
                originalBundle == OwnedReleaseUpdates.original(owned))
        }
        val caddy = specs.single { it.processes.any { process -> process.id == "caddy" } }
        require(caddy.store == RuntimeStore.CANONICAL_V2 &&
            (adoptingOriginal && caddy.ingress == null && caddy.nativeIngress == null ||
                !adoptingOriginal && bundle.recoverySourceKopia == null && bundle.ownedUpdate == null &&
                    caddy.ingress != null)) {
            "Native public issuance needs original ingress; private RESTORE/owned update adopts exact original bytes"
        }
        val memberNames = specs.filter { spec -> spec.processes.any { it.id in setOf("caddy", "livekit") } }
            .map { it.name }.sorted()
        require(memberNames.isNotEmpty() && memberNames.size <= 2)
        val root = base.resolve(generation)
        val intent = GenerationCertificatePublishIntent(operation = operation,
            generation = ReleaseGeneration(generation, expected), host = host,
            approvedHosts = approvedHosts, trust = trust,
            originalBundleSha256 = originalBundle?.let { ReleaseLocks.sha256(json.encodeToString(it).toByteArray()) },
            originalManifestSha256 = originalManifest?.let { ReleaseLocks.sha256(json.encodeToString(it).toByteArray()) },
            recoveredRoot = recovered?.toString())
        require(!Files.exists(root.resolve("credential-publish-$operation.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("credential-publish-$operation.result.json"), NOFOLLOW_LINKS) &&
            trust.sha256 == ReleaseLocks.sha256(data(Path.of(trust.path))))
        save(root.resolve("credential-publish-$operation.intent.json"), json.encodeToString(intent))
        for (path in listOf(root.resolve("credential-revisions"),
            root.resolve("credential-revisions/public"),
            root.resolve("credential-revisions/public/observations"))) {
            if (!Files.exists(path, NOFOLLOW_LINKS)) {
                Files.createDirectory(path, PosixFilePermissions.asFileAttribute(privateDir))
                FileChannel.open(path.parent, READ).use { it.force(true) }
            }
            ReleasePrivateFiles.directory(path)
        }
        PrivateDeployment.withOrderedNativeLocks(memberNames, runtimeBase) {
            val native = backend(bundle)
            memberNames.forEach { name ->
                val spec = specs.single { it.name == name }
                val audit = native.audit(spec, false)
                require(audit.fingerprint == bundle.members.single { it.spec.name == name }.runtimeFingerprint &&
                    audit.maintenanceId == null && audit.existingResources > 0 &&
                    spec.processes.filter { it.id in setOf("caddy", "livekit") }.all { process ->
                        audit.statuses.singleOrNull { it.id == process.id }?.state == "running"
                    }) { "Certificate collection requires actual original/target native Caddy and RTC identity"
                }
            }
            val pin = NativeCredentialRevision.publish(bundle, host, approvedHosts, trust,
                NativeCaddyCertificateCollector(Path.of(trust.path), trust.sha256),
                originalBundle, originalManifest, recovered)
            require(Path.of(pin.path).parent == root.resolve("credential-revisions/public") &&
                ReleaseLocks.sha256(data(Path.of(pin.path))) == pin.sha256)
            save(root.resolve("credential-publish-$operation.result.json"), json.encodeToString(pin))
            pin
        }
    }
    /** No lock acquisition here. A separate dispatch process is never the original retained owner. */
    fun requirePortableQualificationOwner(selected: PortableOwnedInstall) {
        require(portableInstall === selected && generationLockHeld.get() && mutationHeld.get()) {
            "Portable qualification requires the original retained owner thread"
        }
        selected.host.requireOwner()
        selected.host.requireOwnerLocks()
    }

    fun <T> withPortableInstallQualificationUnderHeldOwner(selected: PortableOwnedInstall,
        scope: QualificationControlScope, action: () -> T): T {
        requirePortableQualificationOwner(selected)
        val context = selected.context
        require(scope.portableSite != null && scope.generationId == context.generation)
        val root = context.generationRoot
        val (bundle,specs) = load(context.generation,scope.bundleSha256)
        selected.requireNativeServices(bundle)
        val stage = json.decodeFromString<GenerationOutcome>(data(root.resolve("stage.result.json")).decodeToString())
        require(stage == GenerationOutcome("stage",scope.bundleSha256,true))
        val pin = bundle.members.single()
        val spec = specs.single()
        val delegation = RuntimeQuadletDelegation.portable(selected.host,selected::requireBoundBundle)
        for (id in listOf("bao","caddy")) {
            val process = spec.processes.single { it.id == id && !it.oneShot }
            val lease = delegation.authorize(context.generation,spec.name,id,"start",afterStartAck = true)
            require(lease.ownerPid == ProcessHandle.current().pid() && lease.bundleSha256 == scope.bundleSha256)
            val launch = json.decodeFromString<QuadletLaunchResult>(data(root.resolve(
                "quadlet-launch-${spec.name}-$id.result.json")).decodeToString())
            requireOriginalPortableLaunch(selected.host,spec,process,launch,pin.runtimeFingerprint)
        }
        val result = action()
        requirePortableQualificationOwner(selected)
        return result
    }

    /** INSTALL qualification child and all its controller callbacks retain the original
     * RSS, generation and sorted member locks on this one owner thread. RESTORE needs the
     * source+target cohort and is deliberately not admitted through this entry point. */
    fun <T> withInstallQualificationScope(generation: String, expected: String, action: () -> T): T = mutating {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE)
        val (bundle, specs) = load(generation, expected)
        require(bundle.request.store == RuntimeStore.CANONICAL_V2 && bundle.ownedUpdate == null &&
            bundle.recoverySourceKopia == null && bundle.recoverySourceArchiveSha256 == null)
        SiteOwnerships.checkSealed(bundle)
        QualificationCanonicalTopology.requireOwner(bundle)
        val root = base.resolve(generation)
        val stage = json.decodeFromString<GenerationOutcome>(data(root.resolve("stage.result.json")).decodeToString())
        require(stage.action == "stage" && stage.passed && stage.failureType == null && stage.bundleSha256 == expected)
        val names = specs.map { it.name }.sorted()
        require(names.size == names.toSet().size)
        PrivateDeployment.withOrderedNativeLocks(names, runtimeBase) {
            withMatrixLease(MatrixLeaseContext("INSTALL",generation,expected,null,names.toSet()),action)
        }
    }
    /** Check original actor grants against the sealed one-shot signup inputs, without
     * minting credentials or confusing a completed initializer with native account
     * readback. Called before the first original INSTALL case under the held cohort. */
    fun requireOriginalDonetickActorsUnderHeldScope(scope: QualificationControlScope) {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE &&
            generationLockHeld.get() && mutationHeld.get() && scope.operation == "execute-staged")
        val (bundle, _) = load(scope.generationId, scope.bundleSha256)
        GenerationOriginalActorInputs.requireOriginalDonetick(scope, bundle, base.resolve(scope.generationId), runtimeBase)
    }

    /** First-use Forgejo accounts MUST exist before the original repository journey.
     * Its sole effect is journalled by the app-owned issuer before POST; a lost ACK
     * is never replayed. The bootstrap password is read from the NEW original
     * owner-init volume, not from OLD or regenerated here. */
    fun enrollOriginalForgejoActorsUnderHeldScope(scope: QualificationControlScope) {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE &&
            generationLockHeld.get() && mutationHeld.get() && scope.operation == "execute-staged")
        val (bundle, _) = load(scope.generationId, scope.bundleSha256)
        require(bundle.request.store == RuntimeStore.CANONICAL_V2 && bundle.recoverySourceKopia == null &&
            bundle.recoverySourceArchiveSha256 == null && bundle.ownedUpdate == null)
        val root = base.resolve(scope.generationId)
        val manifest = PackagedGraphFragment.pendingV3R9().first
        val host = "forgejo.datamancy.net"
        val owner = GenerationOriginalActorInputs.credential(scope, "forgejo", "owner")
        val outsider = GenerationOriginalActorInputs.credential(scope, "forgejo", "outsider")
        require(owner.getValue("username").jsonPrimitive.content == "owner" &&
            outsider.getValue("username").jsonPrimitive.content == "outsider" &&
            owner.getValue("password") != outsider.getValue("password"))
        val client = GenerationOriginalActorHttp.client(root, bundle, scope.bundleSha256, manifest, host)
        val bootstrap = ForgejoCiFreshIssuer.credential(bundle, root)
        try {
            val journal = root.resolve("qualification-actor-enrollment")
            require(!Files.exists(journal, NOFOLLOW_LINKS)) {
                "Fresh actor enrollment journal already exists; original effect must not be replayed"
            }
            Files.createDirectory(journal, PosixFilePermissions.asFileAttribute(privateDir))
            ReleasePrivateFiles.sync(root)
            val issued = ForgejoRuntime.enrollFreshActors(client, java.net.URI("https://$host"),
                journal, scope.generationId,
                bootstrap.decodeToString(throwOnInvalidSequence = true),
                owner.getValue("password").jsonPrimitive.content,
                outsider.getValue("password").jsonPrimitive.content)
            require(issued["owner"] == "owner" && issued["outsider"] == "outsider")
        } finally { bootstrap.fill(0) }
    }

    /** Original INSTALL grants are sealed only after genuine enrollment readbacks, while
     * owner/RSS/generation and all native member locks remain held. This never issues users,
     * copies historical identities or turns a source fixture into native evidence. */
    fun stageOriginalQualificationActors(generation: String, expected: String,
        originalContexts: ActivationInput, issuanceReadbacks: Map<String, ActivationInput>): RecoveryActorCustodyManifest =
        withInstallQualificationScope(generation, expected) {
            stageOriginalQualificationActorsUnderHeldScope(generation, expected, originalContexts, issuanceReadbacks)
        }

    /** Reuses the lexical INSTALL owner/native-lock cohort. Never reacquire the
     * member file locks from the completed qualification callback. */
    fun stageOriginalQualificationActorsUnderHeldScope(generation: String, expected: String,
        originalContexts: ActivationInput, issuanceReadbacks: Map<String, ActivationInput>): RecoveryActorCustodyManifest {
        require(generationLockHeld.get() && mutationHeld.get() && base == BASE &&
            runtimeBase == PrivateDeployment.BASE && id.matches(generation) && hash.matches(expected))
        val (bundle, _) = load(generation, expected)
        require(bundle.request.store == RuntimeStore.CANONICAL_V2 && bundle.ownedUpdate == null &&
            bundle.recoverySourceKopia == null && bundle.recoverySourceArchiveSha256 == null)
        val contextPath = Path.of(originalContexts.path)
        require(contextPath.isAbsolute && contextPath.normalize() == contextPath &&
            (contextPath.startsWith(base.resolve(generation)) || contextPath.startsWith(ReleaseDispatch.BASE)) &&
            issuanceReadbacks.values.all { input ->
                val path = Path.of(input.path)
                path.isAbsolute && path.normalize() == path && path.startsWith(base.resolve(generation))
            }) {
            "Original actor issuance must be generation-owned, not caller-supplied external files"
        }
        return RecoveryActorCustody.stage(base.resolve(generation), expected, originalContexts, issuanceReadbacks)
    }

    /** Called ONLY within withRestoredIsolationLocks on the same owner thread.
     * This projects authenticated original actor bytes, never mints replacement grants.
     * RESTORE's source and target cohort locks must not be reacquired here. */
    fun projectRestoredQualificationActors(source: ReleaseGeneration, target: ReleaseGeneration,
        service: String, originalContextsSha256: String,
        originalContext: JsonObject): Pair<JsonObject, List<ActivationInput>> {
        require(generationLockHeld.get() && mutationHeld.get() && base == BASE &&
            runtimeBase == PrivateDeployment.BASE && source.id != target.id) {
            "RESTORE actor projection requires held original source/target owner scope"
        }
        source.validate(); target.validate()
        val (original, sourceSpecs) = load(source.id, source.bundleSha256, checkLiveInputs = false)
        val (restored, targetSpecs) = load(target.id, target.bundleSha256, checkLiveInputs = false)
        QualificationCanonicalTopology.require(original, allowOwnedUpdateSource = original.ownedUpdate != null)
        QualificationCanonicalTopology.require(restored, restoredTarget = true)
        require(restored.recoverySourceKopia?.let { it.generation == source.id &&
            it.bundleSha256 == source.bundleSha256 } == true &&
            sourceSpecs.map { it.name }.toSet().intersect(targetSpecs.map { it.name }.toSet()).isEmpty())
        val sourceRoot = base.resolve(source.id); val targetRoot = base.resolve(target.id)
        val stage = json.decodeFromString<GenerationOutcome>(data(targetRoot.resolve("stage.result.json")).decodeToString())
        require(stage.action == "restore-import" && stage.passed && stage.bundleSha256 == target.bundleSha256)
        // Stopped-source proof is native, not a RESTORE flag or a copied certificate.
        val sourceNative = backend(original)
        require(sourceSpecs.all { spec ->
            val observed = sourceNative.audit(spec, false)
            observed.name == spec.name && observed.statuses.size == spec.processes.size &&
                observed.statuses.all { it.state in setOf("stopped", "exited", "completed") }
        }) { "Original source is not natively stopped under RESTORE cohort locks" }
        require(originalContextsSha256.matches(hash))
        GenerationNativeActorIssuance.verifyOriginal(sourceRoot, source.id, source.bundleSha256,
            originalContextsSha256, service)
        return RecoveryActorCustody.project(sourceRoot, targetRoot, source.bundleSha256,
            service, originalContextsSha256, originalContext)
    }

    /** Direct RestoreTest has no held-capture lease. Quiesce the entire existing source once
     * with an operation-bound backup lease; do not mint another snapshot or replay onboarding.
     * Caller must retain withRestoredIsolationLocks across this and the matching resume. */
    fun directRestoreQuiesce(inventory: AcquiredInventory, source: ReleaseGeneration, target: ReleaseGeneration,
        captureId: String, suiteId: String, route: RestoredOriginalRouteAuthority): ActivationInput = mutating {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE && source.id != target.id &&
            suiteId.matches(Regex("[a-f0-9]{24}")) && captureId.matches(Regex("cap-[a-f0-9]{12}")))
        val (original, specs) = backupSource(inventory, source.id, source.bundleSha256)
        QualificationCanonicalTopology.require(original,
            allowOwnedUpdateSource = original.ownedUpdate != null)
        require(specs.size == 1 && original.ownership != null)
        val (restored, _) = load(target.id, target.bundleSha256)
        require(restored.recoverySourceKopia?.let { it.generation == source.id &&
            it.bundleSha256 == source.bundleSha256 && it.id == captureId } == true)
        val snapshotBytes = data(base.resolve(source.id).resolve("kopia-captures/$captureId/capture.result.json"))
        val snapshot = json.decodeFromString<KopiaCaptureOutcome>(snapshotBytes.decodeToString(throwOnInvalidSequence = true))
        require(snapshot.passed && snapshot.failureType == null && snapshot.snapshot == restored.recoverySourceKopia)
        val access = RuntimeBackupAccess(source.id, captureId, source.bundleSha256).also { it.validate() }
        val parent = privateControlDirectory(base.resolve(source.id).resolve("qualification-direct"))
        val root = privateControlDirectory(parent.resolve(suiteId))
        val path = root.resolve("quiesce.result.json")
        route.recheck()
        require(route.source == source && route.site == original.ownership?.contract?.site &&
            route.approvedHosts == original.ownership?.approvedHosts)
        val routeBytes = json.encodeToString(route).encodeToByteArray()
        ReleasePrivateFiles.save(root.resolve("original-route.json"), routeBytes)
        save(root.resolve("quiesce.intent.json"), json.encodeToString(buildJsonObject {
            put("source", json.encodeToJsonElement(source)); put("target", json.encodeToJsonElement(target))
            put("snapshotSha256", ReleaseLocks.sha256(snapshotBytes))
        }))
        val worker = backupRuntime(original, access)
        specs.forEach { spec -> requireRunning(spec, worker.audit(spec, false)) }
        val claimed = specs.map { it.name to it }.toMap()
        val fences = linkedMapOf<String, String>()
        for (name in claimed.keys.sorted()) {
            val spec = claimed.getValue(name)
            save(root.resolve("claim-$name.intent.json"), json.encodeToString(access))
            worker.claim(spec)
            save(root.resolve("claim-$name.result.json"), json.encodeToString(access))
        }
        for (name in claimed.keys.sortedDescending()) {
            val spec = claimed.getValue(name)
            save(root.resolve("quiesce-$name.intent.json"), json.encodeToString(access))
            fences[name] = worker.quiesce(spec)
            val audit = worker.audit(spec, false)
            require(audit.maintenanceId == fences[name] && audit.statuses.all {
                val process = spec.processes.single { p -> p.id == it.id }
                if (process.oneShot) it.state in setOf("completed", "exited") && it.exitCode == 0
                else it.state == "exited" && it.exitCode in setOf(0, 143)
            })
            save(root.resolve("quiesce-$name.result.json"), json.encodeToString(audit))
        }
        if (original.request.managedLanes != null) {
            val stopped = requireNotNull(GenerationManagedComponents.isolate(original,
                base.resolve(source.id), "restore-$suiteId"))
            require(stopped.brokerSocketAbsent && stopped.lanes.values.all { it.isolated })
        }
        val record = RestoredDirectSourceQuiesce(suiteId = suiteId, source = source, target = target,
            captureId = captureId, fences = fences, snapshotSha256 = ReleaseLocks.sha256(snapshotBytes),
            originalRouteSha256 = ReleaseLocks.sha256(routeBytes))
        save(path, json.encodeToString(record))
        ActivationInput(path.toString(), ReleaseLocks.sha256(data(path)))
    }
    /** One-use direct-source resume only after a real target isolate result and frozen
     * stopped-source leases. A lost acknowledgement never authorizes a second restart. */
    fun directRestoreResume(inventory: AcquiredInventory, quiescence: ActivationInput,
        finalIsolation: ActivationInput): ActivationInput = mutating {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE)
        val path = Path.of(quiescence.path)
        val bytes = data(path)
        require(ReleaseLocks.sha256(bytes) == quiescence.sha256)
        val record = json.decodeFromString<RestoredDirectSourceQuiesce>(bytes.decodeToString(throwOnInvalidSequence = true))
        val routeBytes = data(path.parent.resolve("original-route.json"))
        val route = json.decodeFromString<RestoredOriginalRouteAuthority>(routeBytes
            .decodeToString(throwOnInvalidSequence = true)).also { it.recheck() }
        require(route.source == record.source && record.originalRouteSha256 == ReleaseLocks.sha256(routeBytes))
        require(record.schemaVersion == 2 && path == base.resolve(record.source.id)
            .resolve("qualification-direct/${record.suiteId}/quiesce.result.json") &&
            finalIsolation.path == base.resolve(record.target.id).resolve("isolate.result.json").toString())
        ManagedSavedRestoreCaseProjection.fencePin(base.resolve(record.target.id), record.source, record.target)
        val isolatedBytes = data(Path.of(finalIsolation.path))
        require(ReleaseLocks.sha256(isolatedBytes) == finalIsolation.sha256)
        val isolated = json.decodeFromString<GenerationOutcome>(isolatedBytes.decodeToString(throwOnInvalidSequence = true))
        val (target, targetSpecs) = load(record.target.id, record.target.bundleSha256)
        val (original, specs) = backupSource(inventory, record.source.id, record.source.bundleSha256)
        require(target.recoverySourceKopia?.id == record.captureId &&
            target.recoverySourceKopia?.generation == record.source.id &&
            isolated.action == "isolate" && isolated.passed && isolated.failureType == null &&
            isolated.bundleSha256 == record.target.bundleSha256 &&
            isolated.fences.keys == targetSpecs.map { it.name }.toSet())
        val targetRuntime = backend(target)
        targetSpecs.forEach { spec ->
            val audit = targetRuntime.audit(spec, false)
            require(audit.maintenanceId == isolated.fences[spec.name] && audit.statuses.all {
                it.state == "exited" && it.exitCode in setOf(0, 143)
            })
        }
        val access = RuntimeBackupAccess(record.source.id, record.captureId, record.source.bundleSha256)
        val worker = backupRuntime(original, access)
        require(record.fences.keys == specs.map { it.name }.toSet())
        for (spec in specs) {
            val audit = worker.audit(spec, false)
            require(audit.maintenanceId == record.fences[spec.name] && audit.statuses.all {
                val process = spec.processes.single { p -> p.id == it.id }
                if (process.oneShot) it.state in setOf("completed", "exited") && it.exitCode == 0
                else it.state == "exited" && it.exitCode in setOf(0, 143)
            })
        }
        val root = path.parent
        val available = capacity(original.request.store)
        require(available.availableMemoryMiB - original.memoryReservationMiB >= 16384 &&
            available.usableDiskMiB >= 10240)
        save(root.resolve("resume.intent.json"), json.encodeToString(buildJsonObject {
            put("quiescenceSha256", quiescence.sha256); put("isolationSha256", finalIsolation.sha256)
        }))
        for (spec in specs) {
            save(root.resolve("resume-${spec.name}.intent.json"), json.encodeToString(access))
            worker.resume(spec, record.fences.getValue(spec.name))
            requireRunning(spec, worker.audit(spec, false))
            save(root.resolve("resume-${spec.name}.result.json"), json.encodeToString(access))
        }
        if (original.request.managedLanes != null) {
            val resumed = requireNotNull(GenerationManagedComponents.resumeOriginal(original,
                base.resolve(record.source.id), "restore-${record.suiteId}", "restore-${record.suiteId}"))
            require(resumed.lanes.values.all { !it.isolated } && resumed.brokerMainPid > 1)
        }
        val audits = specs.map { worker.audit(it, false).also { audit -> requireRunning(it, audit) } }
        val auditBytes = json.encodeToString(GenerationInspection(record.source.id, record.source.bundleSha256,
            original.memoryReservationMiB, audits)).encodeToByteArray()
        ReleasePrivateFiles.save(root.resolve("resume.audit.json"), auditBytes)
        for (spec in specs) {
            save(root.resolve("release-${spec.name}.intent.json"), json.encodeToString(access))
            worker.finish(spec)
            save(root.resolve("release-${spec.name}.result.json"), json.encodeToString(access))
        }
        val resultPath = root.resolve("resume.result.json")
        val result = RestoredDirectSourceResume(suiteId = record.suiteId, source = record.source,
            target = record.target, quiescenceSha256 = quiescence.sha256,
            finalIsolationSha256 = finalIsolation.sha256, resumed = true,
            sourceAuditSha256 = ReleaseLocks.sha256(auditBytes))
        save(resultPath, json.encodeToString(result))
        ActivationInput(resultPath.toString(), ReleaseLocks.sha256(data(resultPath)))
    }
    /** Production RESTORE actor keeps its complete source+target member namespace cohort
     * and generation/RSS exclusion across per-case bridge effects, target isolation and
     * actual source resume. Nested runtime operations reenter ONLY this same thread's locks. */
    fun <T> withRestoredIsolationLocks(source: ReleaseGeneration, target: ReleaseGeneration,
        action: () -> T): T = mutating {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE && source.id != target.id)
        source.validate(); target.validate()
        val (original, sourceSpecs) = load(source.id, source.bundleSha256, checkLiveInputs = false)
        val (restored, targetSpecs) = load(target.id, target.bundleSha256, checkLiveInputs = false)
        QualificationCanonicalTopology.requireOwner(original,
            allowOwnedUpdateSource = original.ownedUpdate != null)
        QualificationCanonicalTopology.requireOwner(restored, restoredTarget = true)
        require(sourceSpecs.isNotEmpty() && targetSpecs.isNotEmpty() &&
            (restored.recoverySourceKopia?.let { it.generation == source.id && it.bundleSha256 == source.bundleSha256 } == true ||
                restored.ownedUpdate?.let { it.intent.source == source && OwnedReleaseUpdates.original(it) == original } == true) &&
            targetSpecs.all { it.ingress == null && it.nativeIngress == null && it.processes.none { p -> p.oneShot } })
        val names = (sourceSpecs + targetSpecs).map { it.name }
        require(names.size == names.toSet().size)
        PrivateDeployment.withOrderedNativeLocks(names, runtimeBase) {
            withMatrixLease(MatrixLeaseContext("RESTORE",target.id,target.bundleSha256,source.id,names.toSet()),action)
        }
    }
    /** Native TURN adoption is a distinct one-use effect AFTER an actual effective public
     * Caddy revision, BEFORE A13 is permitted to expose :5349. Retain the source and target
     * native lock cohort through native secret replacement and A15's independent TLS proof. */
    fun adoptEffectiveTurn(operation: String, generation: String, expected: String,
        revision: ActivationInput, approvedHosts: Set<String>, trust: ActivationInput): PublicTurnAdoptionResult = mutating {
        require(base == BASE && runtimeBase == PrivateDeployment.BASE &&
            operation.matches(Regex("[a-z0-9-]{1,64}")) && expected.matches(hash) &&
            Path.of(trust.path).isAbsolute && trust.sha256.matches(hash))
        val (bundle, specs) = load(generation, expected)
        require(bundle.request.store == RuntimeStore.CANONICAL_V2 &&
            specs.count { it.processes.any { process -> process.id == "caddy" } } == 1 &&
            specs.count { it.processes.any { process -> process.id == "livekit" } } == 1)
        val original = when {
            bundle.ownedUpdate != null -> OwnedReleaseUpdates.original(requireNotNull(bundle.ownedUpdate))
            bundle.recoverySourceKopia != null -> {
                val receipt = requireNotNull(bundle.recoverySourceKopia)
                val bytes = data(base.resolve(receipt.generation).resolve("bundle.json"))
                require(ReleaseLocks.sha256(bytes) == receipt.bundleSha256)
                json.decodeFromString<GenerationBundle>(bytes.decodeToString(throwOnInvalidSequence = true))
            }
            else -> bundle
        }
        val owner = requireNotNull(original.ownership)
        SiteOwnerships.checkSealed(original)
        require(approvedHosts == owner.approvedHosts && "rtc.datamancy.net" in approvedHosts &&
            ReleaseLocks.sha256(data(Path.of(trust.path))) == trust.sha256 &&
            revision.sha256.matches(hash))
        val measured = capacity(RuntimeStore.CANONICAL_V2)
        RuntimeLockBudget.requireAvailable(measured.availableRuntimeLocks, specs, workers = 2)
        require(measured.availableMemoryMiB >= bundle.request.memoryHeadroomMiB + 2048 &&
            measured.usableDiskMiB >= bundle.request.diskHeadroomMiB + 512)
        val names = (bundle.members + original.members).filter { pin ->
            pin.spec.processes.any { it.id in setOf("caddy", "livekit") }
        }.map { it.spec.name }.distinct().sorted()
        PrivateDeployment.withOrderedNativeLocks(names, runtimeBase) {
            val runtime = backend(bundle)
            specs.filter { it.processes.any { process -> process.id in setOf("caddy", "livekit") } }
                .forEach { spec ->
                    val audit = runtime.audit(spec, false)
                    require(audit.fingerprint == bundle.members.single { it.spec.name == spec.name }.runtimeFingerprint &&
                        audit.maintenanceId == null && spec.processes.filter { it.id in setOf("caddy", "livekit") }
                            .all { p -> audit.statuses.singleOrNull { it.id == p.id }?.state == "running" })
                }
            NativeCredentialRevision.adoptTurn(bundle, revision, approvedHosts, trust,
                NativeCaddyCertificateCollector(Path.of(trust.path), trust.sha256),
                NativePrivateTurnCredentialActuator(), operation)
        }
    }
    /** Read-only eligibility for enrollment; the backup itself repeats these checks under the operation lock. */
    fun checkBackupSource(inventory: AcquiredInventory, generation: String, expected: String) = locked {
        val (bundle, specs) = backupSource(inventory, generation, expected)
        val runtime = backend(bundle)
        specs.forEach { requireRunning(it, runtime.audit(it, false)) }
    }
    /** A recovered source remains private. Its import proof is not site promotion or a functional acceptance receipt. */
    private fun completedCaptureSource(bundle: GenerationBundle, expected: String, allowRecovered: Boolean) {
        val root = base.resolve(bundle.request.id)
        val stage = json.decodeFromString<GenerationOutcome>(data(root.resolve("stage.result.json")).decodeToString())
        require(stage.passed && stage.failureType == null && stage.bundleSha256 == expected) { "Capture requires completed source staging" }
        val lineage = bundle.recoverySourceKopia
        if (lineage == null) {
            if (bundle.ownedUpdate != null) {
                // Explicitly OWNED import+native migration+startup; never a generic recovered
                // target promoted by a stage.success callback or initializer stripping.
                OwnedReleaseUpdates.validate(bundle)
                val source = requireNotNull(bundle.ownedUpdate)
                require(stage.action == "restore-import" && stage.fences.keys ==
                    bundle.members.map { it.member.name }.toSet() && bundle.recoverySourceArchiveSha256 == null)
                val intent = json.decodeFromString<GenerationIntent>(data(root.resolve("stage.intent.json")).decodeToString())
                require(intent == GenerationIntent("restore-import", expected) &&
                    json.decodeFromString<KopiaSnapshotReceipt>(data(root.resolve("recovery.source.json")).decodeToString()) == source.snapshot)
                val original = load(source.intent.source.id, source.intent.source.bundleSha256,
                    checkLiveInputs = false).first
                require(original == OwnedReleaseUpdates.original(source))
                val held = json.decodeFromString<GenerationHeldCapture>(data(base.resolve(original.request.id)
                    .resolve("backups/${source.snapshot.id}/held.json")).decodeToString()).also { it.validate() }
                require(held.snapshot == source.snapshot && held.access.bundleSha256 == source.intent.source.bundleSha256)
                val receiptHash = KopiaGenerationStore.receiptHash(source.snapshot)
                for (pin in bundle.members) {
                    require(pin.spec.processes.none { it.oneShot })
                    val memberIntent = json.decodeFromString<GenerationIntent>(data(root.resolve(
                        "${pin.member.name}.import.intent.json")).decodeToString())
                    val memberResult = json.decodeFromString<RuntimeAudit>(data(root.resolve(
                        "${pin.member.name}.import.result.json")).decodeToString())
                    require(memberIntent == GenerationIntent("import-member", expected) &&
                        memberResult.name == pin.member.name && memberResult.fingerprint == pin.runtimeFingerprint &&
                        memberResult.maintenanceId == stage.fences[pin.member.name])
                    val marker = "p0v3-native-volume-import-v1\n${pin.runtimeFingerprint}\n$receiptHash\n".toByteArray()
                    for (file in listOf("runtime.import.intent", "runtime.import.complete"))
                        require(data(runtimeBase.resolve(pin.member.name).resolve(file)).contentEquals(marker))
                }
                val started = json.decodeFromString<GenerationOutcome>(data(root.resolve("owned-start.result.json")).decodeToString())
                require(started.action == "owned-start" && started.passed && started.failureType == null &&
                    started.bundleSha256 == expected)
            } else require(bundle.recoverySourceArchiveSha256 == null && stage.action == "stage") {
                "Capture requires a clean installation or explicitly owned update"
            }
            return
        }
        require(allowRecovered && bundle.recoverySourceArchiveSha256 == null && bundle.ownership == null && bundle.assemblySha256 == null &&
            stage.action == "restore-import" && stage.fences.keys == bundle.members.map { it.member.name }.toSet()) { "Private recovered backup authority required" }
        KopiaGenerationStore.validate(lineage)
        require(lineage.generation != bundle.request.id)
        val intent = json.decodeFromString<GenerationIntent>(data(root.resolve("stage.intent.json")).decodeToString())
        require(intent == GenerationIntent("restore-import", expected) && stage.priorIntentSha256 == null)
        require(json.decodeFromString<KopiaSnapshotReceipt>(data(root.resolve("recovery.source.json")).decodeToString()) == lineage) { "Recovery lineage changed" }
        val receiptHash = KopiaGenerationStore.receiptHash(lineage)
        val check = json.decodeFromString<GenerationRecoveryCheck>(data(root.resolve("recovery.check.json")).decodeToString())
        val parent = load(lineage.generation, lineage.bundleSha256, checkLiveInputs = false).first
        require(check.generation == lineage.generation && check.capsule == lineage.id && check.bundleSha256 == lineage.bundleSha256 &&
            check.archiveSha256.isEmpty() && check.kopiaSnapshotId == lineage.snapshotId && check.kopiaReceiptSha256 == receiptHash &&
            !check.functionalRestoreVerified && !check.runtimeImported && check.members.map { it.name } == parent.members.map { it.member.name } &&
            check.members.zip(parent.members).all { (checked, pin) -> checked.fingerprint == pin.runtimeFingerprint &&
                checked.retiredInitializers == pin.spec.processes.filter { it.oneShot }.map { it.id }.toSet() }) { "Recovered source verification differs from lineage" }
        for (pin in bundle.members) {
            require(pin.spec.processes.none { it.oneShot }) { "Recovered backup cannot regain bootstrap processes" }
            val memberIntent = json.decodeFromString<GenerationIntent>(data(root.resolve("${pin.member.name}.import.intent.json")).decodeToString())
            val memberResult = json.decodeFromString<RuntimeAudit>(data(root.resolve("${pin.member.name}.import.result.json")).decodeToString())
            require(memberIntent == GenerationIntent("import-member", expected) && memberResult.name == pin.member.name &&
                memberResult.fingerprint == pin.runtimeFingerprint && memberResult.maintenanceId == stage.fences.getValue(pin.member.name)) {
                "Incomplete or foreign member import history"
            }
            val marker = "p0v3-native-volume-import-v1\n${pin.runtimeFingerprint}\n$receiptHash\n".toByteArray()
            for (file in listOf("runtime.import.intent", "runtime.import.complete"))
                require(data(runtimeBase.resolve(pin.member.name).resolve(file)).contentEquals(marker)) { "Native imported source lineage changed" }
        }
    }
    private fun backupSource(inventory: AcquiredInventory, generation: String, expected: String): Pair<GenerationBundle, List<PrivateDeploymentSpec>> {
        val (bundle, specs) = load(generation, expected)
        require(bundle.recoverySourceArchiveSha256 == null &&
            ((bundle.ownership != null && bundle.recoverySourceKopia == null) || (bundle.ownership == null && bundle.recoverySourceKopia != null))) {
            "Routine backup requires an owned canonical installation or private Kopia recovery"
        }
        if (bundle.ownedUpdate == null) FoundationRestore.bundle(bundle, inventory,
            if (generation == "q-000000000000") "q-111111111111" else "q-000000000000",
            "0".repeat(64), ColdRestoreCohort.WHOLE_RELEASE)
        else {
            OwnedReleaseUpdates.validate(bundle)
            val preparation = json.decodeFromString<ReleaseUpdatePreparation>(data(base.resolve(generation)
                .resolve("owned-import.intent.json")).decodeToString())
            preparation.validate(preparation.intent.source, generation, base)
            require(bundle.ownedUpdate?.intent == preparation.intent &&
                json.decodeFromString<AcquiredInventory>(ReleasePrivateFiles.read(Path.of(
                    preparation.candidateInventory.path)).decodeToString()) == inventory)
        }
        val generationRoot = base.resolve(generation)
        require(!Files.exists(generationRoot.resolve("isolate.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(generationRoot.resolve("kopia-store/snapshot.pending.json"), NOFOLLOW_LINKS) &&
            !Files.exists(generationRoot.resolve("kopia-store/retention.pending.json"), NOFOLLOW_LINKS)) { "Retired or uncertain source cannot be resumed by backup" }
        completedCaptureSource(bundle, expected, allowRecovered = true)
        return bundle to specs
    }
    /** New canonical source only. No permanent isolation history, unknown prior backup or bootstrap replay. */
    fun backupKopia(inventory: AcquiredInventory, generation: String, expected: String, captureId: String,
        custody: Path = Path.of("/mnt/media/p0-v3/kopia-custody"), store: GenerationSnapshotStore? = null): GenerationBackupOutcome =
        requireNotNull(coordinatedBackup(inventory, generation, expected, captureId, custody, store, hold = false).first)

    fun holdKopiaForRestore(inventory: AcquiredInventory, generation: String, expected: String, captureId: String,
        custody: Path = Path.of("/mnt/media/p0-v3/kopia-custody"), store: GenerationSnapshotStore? = null,
        reference: PendingRecoveryOperation? = null): GenerationHeldCapture =
        requireNotNull(coordinatedBackup(inventory, generation, expected, captureId, custody, store, hold = true,
            reference = reference).second) {
            "Source hold failed; retained isolation must be reconciled, never retried"
        }

    private fun coordinatedBackup(inventory: AcquiredInventory, generation: String, expected: String, captureId: String,
        custody: Path, store: GenerationSnapshotStore?, hold: Boolean,
        reference: PendingRecoveryOperation? = null): Pair<GenerationBackupOutcome?, GenerationHeldCapture?> = mutating {
        val access = RuntimeBackupAccess(generation, captureId, expected); access.validate()
        val (bundle, specs) = backupSource(inventory, generation, expected)
        val generationRoot = base.resolve(generation)
        require(!Files.exists(generationRoot.resolve("kopia-captures/$captureId"), NOFOLLOW_LINKS)) { "Capture namespace already exists" }
        val runtime = backupRuntime(bundle, access)
        specs.forEach { requireRunning(it, runtime.audit(it, false)) }
        val measured = capacity(bundle.request.store)
        RuntimeLockBudget.requireAvailable(measured.availableRuntimeLocks, workers = 3)
        require(measured.availableMemoryMiB >= bundle.request.memoryHeadroomMiB + 1024) { "Insufficient routine backup headroom" }
        admitRecoveryScratch(bundle.request, measured, 4)
        val backups = generationRoot.resolve("backups")
        if (!Files.exists(backups, NOFOLLOW_LINKS)) {
            Files.createDirectory(backups, PosixFilePermissions.asFileAttribute(privateDir))
            FileChannel.open(generationRoot, READ).use { it.force(true) }
        }
        directory(backups)
        Files.list(backups).use { entries ->
            val prior = entries.limit(129).toList(); require(prior.size < 128) { "Backup history bound reached; no automatic evidence deletion" }
            for (path in prior) {
                directory(path); require(path.fileName.toString().matches(Regex("cap-[a-f0-9]{12}")))
                val intent = json.decodeFromString<RuntimeBackupAccess>(data(path.resolve("intent.json")).decodeToString())
                val result = json.decodeFromString<GenerationBackupOutcome>(data(path.resolve("result.json")).decodeToString())
                require(intent == RuntimeBackupAccess(generation, path.fileName.toString(), expected) && result.access == intent &&
                    result.passed && result.sourceResumed) { "Incomplete or failed backup requires reconciliation, not another operation ID" }
            }
        }
        val requestedReference = reference ?: PendingRecoveryOperation(if (hold) "held" else "backup", captureId, access)
        require(requestedReference.access == access && (hold || reference == null)) { "Recovery reference access mismatch" }
        val pendingReference = RecoveryReferenceOperations.beginCapture(base, access, requestedReference.kind, requestedReference.id)
        val root = backups.resolve(captureId)
        Files.createDirectory(root, PosixFilePermissions.asFileAttribute(privateDir))
        FileChannel.open(backups, READ).use { it.force(true) }
        save(root.resolve("intent.json"), json.encodeToString(access))
        fun <T> effect(name: String, action: () -> T): T {
            save(root.resolve("$name.intent.json"), json.encodeToString(access))
            return action().also { save(root.resolve("$name.result.json"), json.encodeToString(access)) }
        }
        var snapshot: KopiaSnapshotReceipt? = null
        fun failed(error: Exception): GenerationBackupOutcome {
            var interrupted = Thread.interrupted() || error is InterruptedException
            val result = GenerationBackupOutcome(access, false, snapshot, false, error.javaClass.name)
            var recording: Exception? = null
            fun retain(e: Exception) {
                interrupted = Thread.interrupted() || e is InterruptedException || interrupted
                if (recording == null) recording = e else recording!!.addSuppressed(e)
            }
            try {
                try { save(root.resolve("result.json"), json.encodeToString(result)) }
                catch (e: InterruptedException) { retain(e) }
                catch (e: Exception) { retain(e) }
                // Independent stop/fence result, even if backup result persistence failed.
                try { isolateLocked(generation, expected, runtimeOverride = runtime) }
                catch (e: InterruptedException) { retain(e) }
                catch (e: Exception) { retain(e) }
                recording?.let { it.addSuppressed(error); throw it }
                return result
            } finally { if (interrupted) Thread.currentThread().interrupt() }
        }
        try {
            for (spec in specs) effect("claim-${spec.name}") { runtime.claim(spec) }
            val fences = linkedMapOf<String, String>()
            for (spec in specs.asReversed()) fences[spec.name] = effect("quiesce-${spec.name}") { runtime.quiesce(spec) }
            save(root.resolve("quiesced.json"), json.encodeToString(fences))
            if (bundle.request.managedLanes != null) {
                require(base == BASE && runtimeBase == PrivateDeployment.BASE)
                PrivateDeployment.withOrderedNativeLocks(specs.map { it.name }, runtimeBase) {
                    val stopped = requireNotNull(GenerationManagedComponents.isolate(bundle, generationRoot,
                        "backup-$captureId"))
                    require(stopped.brokerSocketAbsent && stopped.lanes.values.all { it.isolated })
                }
            }
            snapshot = effect("capture") { requireNotNull(captureLocked(generation, expected, captureId, custody, store ?: KopiaGenerationStore.real(inventory, bundle.request.store), runtime, fences).kopia) }
            require(snapshot.id == captureId && snapshot.generation == generation && snapshot.bundleSha256 == expected)
            RecoveryReferenceOperations.bindCaptured(base, pendingReference, snapshot)
            if (hold) {
                val held = GenerationHeldCapture(access, snapshot, fences).also { it.validate() }
                if (pendingReference.kind != "held")
                    RecoveryReferenceOperations.protect(base, snapshot, "unknown", "held-$captureId")
                save(root.resolve("held.json"), json.encodeToString(held))
                return@mutating null to held // No resumed/success outcome and no lease release while the restore target is active.
            }
            val available = capacity(bundle.request.store)
            require(available.availableMemoryMiB >= bundle.memoryReservationMiB + bundle.request.memoryHeadroomMiB &&
                available.usableDiskMiB >= bundle.request.diskHeadroomMiB) { "Insufficient safe resume capacity; source remains fenced" }
            for (spec in specs) effect("resume-${spec.name}") {
                completedCaptureSource(load(generation, expected).first, expected, allowRecovered = true)
                runtime.resume(spec, fences.getValue(spec.name))
                requireRunning(spec, runtime.audit(spec, false))
            }
            val resumedAudits = specs.map { spec -> runtime.audit(spec, false).also { requireRunning(spec, it) } }
            if (bundle.request.managedLanes != null) {
                PrivateDeployment.withOrderedNativeLocks(specs.map { it.name }, runtimeBase) {
                    val managed = requireNotNull(GenerationManagedComponents.resumeOriginal(bundle, generationRoot,
                        "backup-$captureId", "backup-$captureId"))
                    require(managed.lanes.values.all { !it.isolated } && managed.brokerMainPid > 1)
                }
            }
            save(root.resolve("resume.audit.json"), json.encodeToString(GenerationInspection(generation, expected,
                bundle.memoryReservationMiB, resumedAudits)))
            save(root.resolve("resume.verified.json"), json.encodeToString(access))
            for (spec in specs) effect("release-${spec.name}") { runtime.finish(spec) }
            val result = GenerationBackupOutcome(access, true, snapshot, true)
            save(root.resolve("result.json"), json.encodeToString(result))
            RecoveryReferenceOperations.completeBackup(base, access)
            result to null
        } catch (e: InterruptedException) { failed(e); throw e }
        catch (e: Exception) { failed(e) to null }
    }

    /** Resume only this still-held source while the exact imported target is locked, stopped and fenced. */
    fun resumeHeldSourceAfterIsolation(inventory: AcquiredInventory, generation: String, expected: String, captureId: String,
        expectedHeldSha256: String, target: String, targetExpected: String): GenerationBackupOutcome = mutating {
        val access = RuntimeBackupAccess(generation, captureId, expected).also { it.validate() }
        require(hash.matches(expectedHeldSha256) && hash.matches(targetExpected) && id.matches(target) && target != generation)
        val root = base.resolve(generation).resolve("backups/$captureId"); directory(root)
        require(!Files.exists(root.resolve("result.json"), NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("resume.authority.json"), NOFOLLOW_LINKS)) { "Held-source resume already attempted; no replay" }
        val bytes = data(root.resolve("held.json"))
        require(ReleaseLocks.sha256(bytes) == expectedHeldSha256)
        val held = json.decodeFromString<GenerationHeldCapture>(bytes.decodeToString()).also { it.validate() }
        require(held.access == access && held.sha256 == expectedHeldSha256 &&
            json.decodeFromString<RuntimeBackupAccess>(data(root.resolve("intent.json")).decodeToString()) == access)
        val capture = json.decodeFromString<KopiaCaptureOutcome>(data(base.resolve(generation)
            .resolve("kopia-captures/$captureId/capture.result.json")).decodeToString())
        require(capture.passed && capture.failureType == null && capture.id == captureId &&
            capture.bundleSha256 == expected && capture.snapshot == held.snapshot) { "Held snapshot lineage changed" }
        val (bundle, specs) = backupSource(inventory, generation, expected)
        require(held.fences.keys == specs.map { it.name }.toSet())
        val (targetBundle, targets) = load(target, targetExpected)
        require((targetBundle.recoverySourceKopia == held.snapshot ||
            targetBundle.ownedUpdate?.let { owned ->
                owned.snapshot == held.snapshot && OwnedReleaseUpdates.original(owned) == bundle &&
                    owned.intent.source == ReleaseGeneration(generation, expected)
            } == true) && targets.none { it.name in held.fences } &&
            targets.all { spec -> spec.processes.none { it.oneShot } }) { "Exact initializer-free imported or owned-update target required" }
        completedCaptureSource(targetBundle, targetExpected, allowRecovered = true)
        ManagedSavedRestoreCaseProjection.fencePin(base.resolve(target), ReleaseGeneration(generation, expected),
            ReleaseGeneration(target, targetExpected))
        val targetRuntime = backend(targetBundle)
        val cold = targetRuntime as? ColdGenerationBackend ?: error("Target isolation observer unavailable")
        val observations = targets.associate { it.name to targetRuntime.audit(it, false) }
        val isolation = isolationOutcomes(base.resolve(target), targetExpected).firstOrNull { outcome ->
            outcome.passed && outcome.failureType == null && outcome.fences.keys == targets.map { it.name }.toSet() &&
                observations.all { (name, observed) -> observed.maintenanceId == outcome.fences[name] &&
                    observed.statuses.all { it.state == "exited" && it.exitCode in setOf(0, 143) } }
        } ?: error("Target isolation must be verified before source resume")
        val runtime = backupRuntime(bundle, access)
        val frozenTargets = mutableListOf<FrozenRuntimeObservation>()
        fun frozen(index: Int): GenerationBackupOutcome {
            if (index < targets.size) return cold.withFrozen(targets[index], isolation.fences.getValue(targets[index].name)) { observed ->
                val pin = targetBundle.members[index]
                require(observed.name == pin.member.name && observed.fingerprint == pin.runtimeFingerprint &&
                    observed.fenceId == isolation.fences[observed.name] && observed.completedInitializers.isEmpty() &&
                    observed.statuses.map { it.id }.toSet() == pin.spec.processes.map { it.id }.toSet() &&
                    observed.statuses.size == pin.spec.processes.size && observed.statuses.all { it.state == "exited" && it.exitCode in setOf(0, 143) })
                frozenTargets += observed
                frozen(index + 1)
            }
            // All target runtime locks stay held through every source resume and lease release.
            val available = capacity(bundle.request.store)
            require(available.availableMemoryMiB >= bundle.memoryReservationMiB + bundle.request.memoryHeadroomMiB &&
                available.usableDiskMiB >= bundle.request.diskHeadroomMiB) { "Insufficient safe resume capacity; source remains fenced" }
            RuntimeLockBudget.requireAvailable(available.availableRuntimeLocks, specs + targets, workers = 0)
            specs.forEach { spec ->
                val observed = runtime.audit(spec, false)
                require(observed.name == spec.name && observed.fingerprint == bundle.members.single { it.member.name == spec.name }.runtimeFingerprint &&
                    observed.statuses.size == spec.processes.size && observed.statuses.map { it.id }.toSet() == spec.processes.map { it.id }.toSet() &&
                    observed.maintenanceId == held.fences.getValue(spec.name) && observed.statuses.all {
                    if (spec.processes.single { p -> p.id == it.id }.oneShot) it.state in setOf("completed", "exited") && it.exitCode == 0
                    else it.state == "exited" && it.exitCode in setOf(0, 143)
                }) { "Held source changed before resume" }
            }
            save(root.resolve("resume.authority.json"), json.encodeToString(HeldSourceResumeAuthority(expectedHeldSha256, target, targetExpected, isolation.fences)))
            fun effect(name: String, action: () -> Unit) {
                if (Thread.currentThread().isInterrupted) throw InterruptedException("Held-source resume interrupted")
                save(root.resolve("$name.intent.json"), json.encodeToString(access)); action()
                save(root.resolve("$name.result.json"), json.encodeToString(access))
            }
            try {
                for (spec in specs) effect("resume-${spec.name}") {
                    completedCaptureSource(load(generation, expected).first, expected, allowRecovered = true)
                    runtime.resume(spec, held.fences.getValue(spec.name)); requireRunning(spec, runtime.audit(spec, false))
                }
                specs.forEach { requireRunning(it, runtime.audit(it, false)) }
                if (bundle.request.managedLanes != null) {
                    require(base == BASE && runtimeBase == PrivateDeployment.BASE)
                    val managed = requireNotNull(if (bundle.ownedUpdate == null)
                        GenerationManagedComponents.resumeOriginal(bundle,
                            base.resolve(generation), "backup-$captureId", "restore-$captureId")
                    else GenerationManagedComponents.resumeOwnedCandidate(bundle,
                        base.resolve(generation), "backup-$captureId", "restore-$captureId"))
                    require(managed.lanes.values.all { !it.isolated } && managed.brokerMainPid > 1)
                }
                save(root.resolve("resume.verified.json"), json.encodeToString(access))
                for (spec in specs) effect("release-${spec.name}") { runtime.finish(spec) }
                val result = GenerationBackupOutcome(access, true, held.snapshot, true)
                val sourceObservations = specs.map { spec -> runtime.audit(spec, false).also { requireRunning(spec, it) } }
                save(root.resolve("result.json"), json.encodeToString(result))
                val proof = GenerationCompletionProof(access = access, heldSha256 = expectedHeldSha256,
                    snapshotId = held.snapshot.snapshotId, target = target, targetBundleSha256 = targetExpected,
                    targetFences = isolation.fences,
                    sourceResultSha256 = ReleaseLocks.sha256(data(root.resolve("result.json"))),
                    resumeAuthoritySha256 = ReleaseLocks.sha256(data(root.resolve("resume.authority.json"))),
                    sourceObservations = sourceObservations, targetObservations = frozenTargets.toList())
                proof.validate()
                save(root.resolve("completion.proof.json"), json.encodeToString(proof))
                RecoveryReferenceOperations.authority(base, generation, expected)
                    .retireHeldSource(captureId, target, targetExpected)
                return result
            } catch (failure: Exception) {
                val interrupted = Thread.interrupted() || failure is InterruptedException
                try {
                    try { save(root.resolve("result.json"), json.encodeToString(GenerationBackupOutcome(access, false, held.snapshot, false, failure.javaClass.name))) }
                    finally { isolateLocked(generation, expected, runtimeOverride = runtime) }
                    throw failure
                } finally { if (interrupted) Thread.currentThread().interrupt() }
            }
        }
        if (runtimeBase == PrivateDeployment.BASE)
            PrivateDeployment.withOrderedNativeLocks((specs + targets).map { it.name }, runtimeBase) { frozen(0) }
        else frozen(0) // Unit-only injected transports provide their own native isolation.
    }
    /** Read and independently re-observe a controller-written held recovery completion.
     * This grants neither functional acceptance nor publication, and never resumes anything.
     */
    fun completionProof(generation: String, expected: String, captureId: String,
        target: String, targetExpected: String): GenerationCompletionReceipt = locked {
        completionProofLocked(generation, expected, captureId, target, targetExpected)
    }
    private fun completionProofLocked(generation: String, expected: String, captureId: String,
        target: String, targetExpected: String): GenerationCompletionReceipt {
        val access = RuntimeBackupAccess(generation, captureId, expected).also { it.validate() }
        require(id.matches(target) && target != generation && hash.matches(targetExpected))
        val root = base.resolve(generation).resolve("backups/$captureId")
        val path = root.resolve("completion.proof.json")
        val bytes = data(path)
        val proof = try { json.decodeFromString<GenerationCompletionProof>(bytes.decodeToString(throwOnInvalidSequence = true)) }
            catch (_: Exception) { error("Invalid private generation completion proof") }
        proof.validate()
        require(proof.access == access && proof.target == target && proof.targetBundleSha256 == targetExpected &&
            proof.sourceResultSha256 == ReleaseLocks.sha256(data(root.resolve("result.json"))) &&
            proof.resumeAuthoritySha256 == ReleaseLocks.sha256(data(root.resolve("resume.authority.json"))) &&
            proof.heldSha256 == ReleaseLocks.sha256(data(root.resolve("held.json")))) { "Completion proof lineage changed" }
        val result = json.decodeFromString<GenerationBackupOutcome>(data(root.resolve("result.json")).decodeToString())
        val authority = json.decodeFromString<HeldSourceResumeAuthority>(data(root.resolve("resume.authority.json")).decodeToString())
        require(result.access == access && result.passed && result.sourceResumed && result.failureType == null &&
            result.snapshot?.snapshotId == proof.snapshotId && authority.heldSha256 == proof.heldSha256 &&
            authority.target == target && authority.targetBundleSha256 == targetExpected && authority.targetFences == proof.targetFences)
        val (sourceBundle, sources) = load(generation, expected)
        val (restoredBundle, restored) = load(target, targetExpected)
        require((restoredBundle.recoverySourceKopia == result.snapshot ||
            restoredBundle.ownedUpdate?.let { owned ->
                owned.snapshot == result.snapshot && OwnedReleaseUpdates.original(owned) == sourceBundle &&
                    owned.intent.source == ReleaseGeneration(generation, expected)
            } == true) &&
            proof.sourceObservations.map { it.name } == sources.map { it.name } &&
            proof.targetObservations.map { it.name } == restored.map { it.name }) { "Foreign completion cohort" }
        val sourceRuntime = backend(sourceBundle)
        sources.forEach { requireRunning(it, sourceRuntime.audit(it, false)) }
        val targetRuntime = backend(restoredBundle)
        val cold = targetRuntime as? ColdGenerationBackend ?: error("Native target isolation observer unavailable")
        fun observe(index: Int) {
            if (index == restored.size) return
            val spec = restored[index]
            cold.withFrozen(spec, proof.targetFences.getValue(spec.name)) { observed ->
                require(observed == proof.targetObservations[index]) { "Target isolation changed after completion" }
                observe(index + 1)
            }
        }
        observe(0)
        return GenerationCompletionReceipt(proof, ActivationInput(path.toString(), ReleaseLocks.sha256(bytes)))
    }

    /** Controller-ordered first-install reference terminal. Keep the source generation lock
     * through both native completion readbacks and append-only site protection retirement. */
    /** Candidate isolation before rollback when there is no sealed candidate to inspect. */
    fun proveOwnedTargetAbsent(preparation: ReleaseUpdatePreparation,
        transactionId: String): NativeOwnedTargetAbsence = mutating {
        val intent = preparation.intent
        preparation.validate(intent.source, intent.targetGeneration, base)
        val tx = base.parent.resolve("release-transactions").resolve(transactionId)
        val request = json.decodeFromString<ReleaseTransactionRequest>(data(tx.resolve("request.json")).decodeToString())
        val journal = TransactionJournal.verify(tx.resolve("transaction.jsonl"))
        require(request.updatePreparation == preparation && request.snapshotId.matches(Regex("cap-[a-f0-9]{12}")) &&
            journal.last().phase == Phase.RECOVERY_REQUIRED &&
            journal.none { it.phase in setOf(Phase.STAGED, Phase.CUTOVER_RESTRICTED, Phase.ACCEPTED,
                Phase.ACTIVATION_STARTED, Phase.COMMITTED) })
        val target = base.resolve(intent.targetGeneration)
        require(!Files.exists(target.resolve("bundle.json"), NOFOLLOW_LINKS) &&
            !Files.exists(target.resolve("stage.intent.json"), NOFOLLOW_LINKS) &&
            !Files.exists(target.resolve("stage.result.json"), NOFOLLOW_LINKS) &&
            !Files.exists(target.resolve("no-target.isolate.json"), NOFOLLOW_LINKS))
        if (Files.exists(target.resolve("owned-import.intent.json"), NOFOLLOW_LINKS))
            require(json.decodeFromString<ReleaseUpdatePreparation>(data(target.resolve(
                "owned-import.intent.json")).decodeToString()) == preparation)
        val (source, _) = load(intent.source.id, intent.source.bundleSha256)
        val held = json.decodeFromString<GenerationHeldCapture>(data(base.resolve(intent.source.id)
            .resolve("backups/${request.snapshotId}/held.json")).decodeToString()).also { it.validate() }
        RecoveryReferences(base.resolve(intent.source.id).resolve("recovery-references"))
            .requireBound("rollback", transactionId, held.snapshot)
        val targetMembers = source.members.map { pin ->
            require(pin.spec.name.startsWith("${intent.source.id}-"))
            intent.targetGeneration + pin.spec.name.removePrefix(intent.source.id)
        }
        PrivateDeployment.withOrderedNativeLocks(targetMembers, runtimeBase) {
            val probe = PrivateDeployment.observeAbsentOwnedTarget(source, intent.source.bundleSha256,
                intent.targetGeneration, runtimeRoot = runtimeBase)
            if (!Files.exists(target, NOFOLLOW_LINKS)) directory(target)
            save(target.resolve("no-target.isolate.json"), json.encodeToString(probe))
            probe
        }
    }
    /** Early owned PREPARED import never sealed a target. A native Podman namespace census,
     * not missing files or an import callback, authorizes original source resume. No retry of
     * an uncertain native write is possible; the original snapshot stays protected. */
    fun resumeOwnedWithoutTarget(preparation: ReleaseUpdatePreparation, capture: String,
        transactionId: String): OwnedUpdateNoTargetRollbackResult = mutating {
        val intent = preparation.intent
        preparation.validate(intent.source, intent.targetGeneration, base)
        require(transactionId.matches(Regex("[a-z][a-z0-9-]{0,63}")) && capture.matches(Regex("cap-[a-f0-9]{12}")))
        val txRoot = base.parent.resolve("release-transactions").resolve(transactionId)
        val request = json.decodeFromString<ReleaseTransactionRequest>(data(txRoot.resolve("request.json")).decodeToString())
        val journal = TransactionJournal.verify(txRoot.resolve("transaction.jsonl"))
        require(request.updatePreparation == preparation && request.snapshotId == capture &&
            journal.last().phase == Phase.RECOVERY_REQUIRED &&
            journal.none { it.phase in setOf(Phase.STAGED, Phase.CUTOVER_RESTRICTED, Phase.ACCEPTED,
                Phase.ACTIVATION_STARTED, Phase.COMMITTED) }) {
            "No-target rollback is confined to the pre-public-effect PREPARED failure"
        }
        val targetRoot = base.resolve(intent.targetGeneration)
        require(!Files.exists(targetRoot.resolve("bundle.json"), NOFOLLOW_LINKS) &&
            !Files.exists(targetRoot.resolve("stage.result.json"), NOFOLLOW_LINKS) &&
            !Files.exists(targetRoot.resolve("stage.intent.json"), NOFOLLOW_LINKS)) {
            "An attempted owned target requires full native isolation/reconciliation"
        }
        if (Files.exists(targetRoot.resolve("owned-import.intent.json"), NOFOLLOW_LINKS))
            require(json.decodeFromString<ReleaseUpdatePreparation>(data(targetRoot.resolve(
                "owned-import.intent.json")).decodeToString()) == preparation)
        val (source, specs) = load(intent.source.id, intent.source.bundleSha256)
        val backupRoot = base.resolve(intent.source.id).resolve("backups/$capture")
        val heldBytes = data(backupRoot.resolve("held.json"))
        val held = json.decodeFromString<GenerationHeldCapture>(heldBytes.decodeToString()).also { it.validate() }
        require(held.access == RuntimeBackupAccess(intent.source.id, capture, intent.source.bundleSha256) &&
            held.snapshot.id == capture && held.fences.keys == specs.map { it.name }.toSet() &&
            !Files.exists(backupRoot.resolve("result.json"), NOFOLLOW_LINKS) &&
            !Files.exists(backupRoot.resolve("no-target.resume.intent.json"), NOFOLLOW_LINKS))
        RecoveryReferences(base.resolve(intent.source.id).resolve("recovery-references"))
            .requireBound("rollback", transactionId, held.snapshot)
        val captureResult = json.decodeFromString<KopiaCaptureOutcome>(data(base.resolve(intent.source.id)
            .resolve("kopia-captures/$capture/capture.result.json")).decodeToString())
        require(captureResult.passed && captureResult.snapshot == held.snapshot)
        val available = capacity(RuntimeStore.CANONICAL_V2)
        require(available.availableMemoryMiB >= source.memoryReservationMiB + source.request.memoryHeadroomMiB &&
            available.usableDiskMiB >= source.request.diskHeadroomMiB)
        RuntimeLockBudget.requireAvailable(available.availableRuntimeLocks, specs + specs, workers = 0)
        val originalRuntime = backupRuntime(source, held.access)
        specs.forEach { spec ->
            val observed = originalRuntime.audit(spec, false)
            require(observed.name == spec.name && observed.existingResources > 0 &&
                observed.fingerprint == source.members.single { it.spec.name == spec.name }.runtimeFingerprint &&
                observed.maintenanceId == held.fences[spec.name] &&
                observed.statuses.map { it.id }.toSet() == spec.processes.map { it.id }.toSet() &&
                observed.statuses.size == spec.processes.size && observed.statuses.all { status ->
                    if (spec.processes.single { it.id == status.id }.oneShot)
                        status.state in setOf("exited", "completed") && status.exitCode == 0
                    else status.state == "exited" && status.exitCode in setOf(0, 143)
                }) { "Original native source changed while the no-target import was uncertain" }
        }
        val siteId = requireNotNull(source.ownership).contract.site
        val siteHead = ActiveSiteRegistry.BASE.resolve(ReleaseLocks.sha256(siteId.toByteArray())).resolve("head.json")
        val siteHeadBytes = data(siteHead)
        val ownerHead = json.decodeFromString<ActiveSiteHead>(siteHeadBytes.decodeToString())
        val ownerBytes = data(siteHead.parent.resolve(if (ownerHead.ordinal == 0) "bootstrap.json"
            else "rev-${ownerHead.ordinal}.json"))
        require(ReleaseLocks.sha256(ownerBytes) == ownerHead.revisionSha256 && ownerHead.ordinal in 0..256 &&
            (if (ownerHead.ordinal == 0) {
                val approved = json.decodeFromString<ActiveSiteBootstrap>(ownerBytes.decodeToString())
                ActiveSiteRegistry.real(txRoot.resolve("transaction.jsonl"), siteId,
                    requireNotNull(source.ownership).approvedHosts, intent.source,
                    Path.of("/mnt/media/p0-v3/release-activation-consumptions")
                        .resolve("${intent.source.id}.consumed.json"))
                    .validateBootstrap(approved, siteHead.parent)
                approved.source == intent.source && approved.siteId == siteId
            } else json.decodeFromString<ActiveSiteSelection>(ownerBytes.decodeToString()).deployment.let {
                it.generationId == intent.source.id && it.bundleSha256 == intent.source.bundleSha256
            })) { "Original site ceased to own its exact public identity; no unsafe source resume" }
        val isolated = json.decodeFromString<NativeOwnedTargetAbsence>(data(targetRoot.resolve(
            "no-target.isolate.json")).decodeToString())
        require(isolated.source == intent.source && isolated.targetGeneration == intent.targetGeneration &&
            isolated.runtimeMemberDirectoriesEmpty && isolated.targetMembers == source.members.map {
                intent.targetGeneration + it.spec.name.removePrefix(intent.source.id)
            }.sorted()) { "Native no-target isolation must precede original source resume" }
        val restoreBytes = data(base.resolve(request.restoreTarget).resolve("bundle.json"))
        val restoreHash = ReleaseLocks.sha256(restoreBytes)
        val (functional, functionalSpecs) = load(request.restoreTarget, restoreHash)
        require(functional.recoverySourceKopia == held.snapshot && functional.ownership == null &&
            functionalSpecs.none { it.ingress != null || it.nativeIngress != null || it.processes.any(RuntimeProcess::oneShot) }) {
            "Original functional RESTORE target must remain private and exact before source resume"
        }
        val functionalIsolation = json.decodeFromString<GenerationOutcome>(data(base.resolve(request.restoreTarget)
            .resolve("isolate.result.json")).decodeToString())
        require(functionalIsolation.action == "isolate" && functionalIsolation.passed &&
            functionalIsolation.bundleSha256 == restoreHash &&
            functionalIsolation.fences.keys == functionalSpecs.map { it.name }.toSet())
        val functionalCold = backend(functional) as? ColdGenerationBackend ?: error("Original restore isolation unavailable")
        val absenceIntent = backupRoot.resolve("no-target.resume.intent.json")
        save(absenceIntent, json.encodeToString(preparation))
        fun resumeLocked(): OwnedUpdateNoTargetRollbackResult {
        val absence = PrivateDeployment.observeAbsentOwnedTarget(source, intent.source.bundleSha256,
            intent.targetGeneration, runtimeRoot = runtimeBase)
        val absencePath = targetRoot.resolve("no-target.native.json")
        if (!Files.exists(targetRoot, NOFOLLOW_LINKS)) directory(targetRoot)
        val absenceBytes = json.encodeToString(absence).toByteArray()
        save(absencePath, absenceBytes)
        val nativePin = ActivationInput(absencePath.toString(), ReleaseLocks.sha256(absenceBytes))
        // No target resource can be prepared through this controller while the global generation
        // mutation/RSS operation exclusion is held; an independent native census is captured.
        fun effect(spec: PrivateDeploymentSpec) {
            save(backupRoot.resolve("no-target.resume-${spec.name}.intent.json"), json.encodeToString(held.access))
            completedCaptureSource(source, intent.source.bundleSha256, allowRecovered = false)
            originalRuntime.resume(spec, held.fences.getValue(spec.name))
            requireRunning(spec, originalRuntime.audit(spec, false))
            save(backupRoot.resolve("no-target.resume-${spec.name}.result.json"), json.encodeToString(held.access))
        }
        return try {
            specs.sortedBy { it.name }.forEach(::effect)
            if (source.request.managedLanes != null) {
                require(base == BASE && runtimeBase == PrivateDeployment.BASE)
                val managed = requireNotNull(GenerationManagedComponents.resumeOriginal(source,
                    base.resolve(intent.source.id), "backup-$capture", "early-$capture"))
                require(managed.lanes.values.all { !it.isolated } && managed.brokerMainPid > 1)
            }
            val audit = GenerationInspection(intent.source.id, intent.source.bundleSha256,
                source.memoryReservationMiB, specs.map { spec -> originalRuntime.audit(spec, false).also {
                    requireRunning(spec, it)
                } })
            val auditBytes = json.encodeToString(audit).toByteArray()
            val auditPath = backupRoot.resolve("no-target.resume.audit.json")
            save(auditPath, auditBytes)
            specs.sortedBy { it.name }.forEach { spec ->
                save(backupRoot.resolve("no-target.finish-${spec.name}.intent.json"), json.encodeToString(held.access))
                originalRuntime.finish(spec)
                save(backupRoot.resolve("no-target.finish-${spec.name}.result.json"), json.encodeToString(held.access))
            }
            val native = GenerationBackupOutcome(held.access, true, held.snapshot, true)
            val nativeBytes = json.encodeToString(native).toByteArray()
            save(backupRoot.resolve("no-target.resume.result.json"), nativeBytes)
            val proof = OwnedUpdateNoTargetSourceResumeProof(originalHeldSha256 = ReleaseLocks.sha256(heldBytes),
                nativeAbsenceSha256 = nativePin.sha256, resumedMembers = specs.map { it.name }.sorted(),
                resumeResultSha256 = ReleaseLocks.sha256(nativeBytes), sourceAuditSha256 = ReleaseLocks.sha256(auditBytes))
            val proofBytes = json.encodeToString(proof).toByteArray()
            val proofPath = backupRoot.resolve("no-target.resume.proof.json")
            save(proofPath, proofBytes)
            val result = OwnedUpdateNoTargetRollbackResult(transactionId = transactionId, source = intent.source,
                originalHeldSha256 = ReleaseLocks.sha256(heldBytes), targetGeneration = intent.targetGeneration,
                nativeAbsence = nativePin, sourceResumeAudit = ActivationInput(auditPath.toString(),
                    ReleaseLocks.sha256(auditBytes)), sourceResumeProof = ActivationInput(proofPath.toString(),
                    ReleaseLocks.sha256(proofBytes)), originalSiteHead = ActivationInput(siteHead.toString(),
                    ReleaseLocks.sha256(siteHeadBytes)))
            save(backupRoot.resolve("no-target.rollback.result.json"), json.encodeToString(result))
            result
        } catch (failure: Exception) {
            val interrupted = Thread.interrupted() || failure is InterruptedException
            try { save(backupRoot.resolve("no-target.resume.failure.json"), json.encodeToString(
                GenerationOutcome("no-target-resume", intent.source.bundleSha256, false,
                    failure.javaClass.name))) }
            finally { if (interrupted) Thread.currentThread().interrupt() }
            throw failure
        }
        }
        fun withFunctionalIsolation(index: Int): OwnedUpdateNoTargetRollbackResult {
            if (index == functionalSpecs.size) return resumeLocked()
            val spec = functionalSpecs[index]
            return functionalCold.withFrozen(spec, functionalIsolation.fences.getValue(spec.name)) { observed ->
                require(observed.name == spec.name && observed.fenceId == functionalIsolation.fences[spec.name] &&
                    observed.statuses.all { it.state == "exited" && it.exitCode in setOf(0, 143) }) {
                    "Functional RESTORE target could write during original no-target rollback"
                }
                withFunctionalIsolation(index + 1)
            }
        }
        val locks = specs.map { it.name } + isolated.targetMembers + functionalSpecs.map { it.name }
        return@mutating if (runtimeBase == PrivateDeployment.BASE)
            PrivateDeployment.withOrderedNativeLocks(locks, runtimeBase) { withFunctionalIsolation(0) }
        else withFunctionalIsolation(0) // Unit-only injected transports supply their own native isolation.
    }
    /** No sealed candidate existed; release only the already protected original claims
     * after A04's distinct RSS completion and independently repeated native readback. */
    fun retireOwnedEarlyRollback(result: OwnedUpdateNoTargetRollbackResult) = mutating {
        result.source.validate()
        val (original, specs) = load(result.source.id, result.source.bundleSha256)
        require(!Files.exists(base.resolve(result.targetGeneration).resolve("bundle.json"), NOFOLLOW_LINKS))
        val transaction = json.decodeFromString<ReleaseTransactionRequest>(data(base.parent
            .resolve("release-transactions/${result.transactionId}/request.json")).decodeToString())
        require(transaction.snapshotId.matches(Regex("cap-[a-f0-9]{12}")))
        val restoredBytes = data(base.resolve(transaction.restoreTarget).resolve("bundle.json"))
        val (restored, restoredSpecs) = load(transaction.restoreTarget, ReleaseLocks.sha256(restoredBytes))
        val isolation = json.decodeFromString<GenerationOutcome>(data(base.resolve(transaction.restoreTarget)
            .resolve("isolate.result.json")).decodeToString())
        require(isolation.action == "isolate" && isolation.passed &&
            isolation.bundleSha256 == ReleaseLocks.sha256(restoredBytes) &&
            isolation.fences.keys == restoredSpecs.map { it.name }.toSet())
        val restoredCold = backend(restored) as? ColdGenerationBackend ?: error("Original restore isolation unavailable")
        fun close(): Unit {
        val observed = specs.map { backend(original).audit(it, false) }
        require(observed.size == original.members.size && observed.zip(original.members).all { (audit, pin) ->
            audit.name == pin.spec.name && audit.fingerprint == pin.runtimeFingerprint &&
                audit.maintenanceId == null && audit.existingResources > 0 &&
                pin.spec.processes.filterNot(RuntimeProcess::oneShot).all { process ->
                    audit.statuses.singleOrNull { it.id == process.id }?.state == "running"
                }
        }) { "No-target original source is not actually running after held operation completion" }
        val present = PrivateDeployment.observeAbsentOwnedTarget(original, result.source.bundleSha256,
            result.targetGeneration, runtimeRoot = runtimeBase)
        require(present.source == result.source && present.targetGeneration == result.targetGeneration &&
            present.runtimeMemberDirectoriesEmpty && present.targetMembers.isNotEmpty())
        RecoveryReferences(base.resolve(result.source.id).resolve("recovery-references"))
            .retireEarlyOwned(result)
        }
        fun withRestored(index: Int) {
            if (index == restoredSpecs.size) { close(); return }
            val spec = restoredSpecs[index]
            restoredCold.withFrozen(spec, isolation.fences.getValue(spec.name)) { observed ->
                require(observed.name == spec.name && observed.fenceId == isolation.fences[spec.name] &&
                    observed.statuses.all { it.state == "exited" && it.exitCode in setOf(0, 143) })
                withRestored(index + 1)
            }
        }
        val targetMembers = original.members.map { result.targetGeneration +
            it.spec.name.removePrefix(result.source.id) }
        val all = specs.map { it.name } + targetMembers + restoredSpecs.map { it.name }
        if (runtimeBase == PrivateDeployment.BASE)
            PrivateDeployment.withOrderedNativeLocks(all, runtimeBase) { withRestored(0) }
        else withRestored(0)
    }
    /** Close four exact owned operation claims, not the former site's selected snapshot.
     * All frozen members remain isolated across both reference ledgers. */
    fun retireOwnedReferences(terminals: List<OwnedUpdateReferenceTerminal>) {
        require(terminals.map { it.kind }.toSet() == setOf("rollback", "import", "qualification", "activation") &&
            terminals.size == 4 && terminals.map { it.transactionId }.toSet().size == 1 &&
            terminals.map { it.source }.toSet().size == 1 &&
            terminals.map { it.targetGeneration to it.targetBundleSha256 }.toSet().size == 1 &&
            terminals.map { it.original }.toSet().size == 1 &&
            terminals.map { it.activeSite != null }.toSet().size == 1)
        val first = terminals.first()
        val committed = first.activeSite != null
        mutating {
            val (source, sourceSpecs) = load(first.source.id, first.source.bundleSha256)
            val (candidate, candidateSpecs) = load(first.targetGeneration, first.targetBundleSha256)
            require(candidate.ownedUpdate?.original == source && candidate.ownedUpdate?.snapshot == first.original)
            val primaryFences = if (committed) {
                val original = json.decodeFromString<GenerationHeldCapture>(data(base.resolve(first.source.id)
                    .resolve("backups/${first.original.id}/held.json")).decodeToString()).also { it.validate() }
                require(original.snapshot == first.original)
                original.fences
            } else {
                val isolated = json.decodeFromString<GenerationOutcome>(data(base.resolve(first.targetGeneration)
                    .resolve("isolate.result.json")).decodeToString())
                require(isolated.passed && isolated.bundleSha256 == first.targetBundleSha256)
                isolated.fences
            }
            val request = json.decodeFromString<ReleaseTransactionRequest>(data(base.parent
                .resolve("release-transactions/${first.transactionId}/request.json")).decodeToString())
            val stageBytes = data(base.resolve(request.restoreTarget).resolve("bundle.json"))
            val (originalFunctional, originalFunctionalSpecs) = load(request.restoreTarget, ReleaseLocks.sha256(stageBytes))
            require(originalFunctional.recoverySourceKopia == first.original && originalFunctional.ownership == null)
            val stagedIsolation = json.decodeFromString<GenerationOutcome>(data(base.resolve(request.restoreTarget)
                .resolve("isolate.result.json")).decodeToString())
            require(stagedIsolation.action == "isolate" && stagedIsolation.passed &&
                stagedIsolation.bundleSha256 == ReleaseLocks.sha256(stageBytes) &&
                stagedIsolation.fences.keys == originalFunctionalSpecs.map { it.name }.toSet())
            val frozen = ((if (committed) sourceSpecs.map { Triple(source, it, primaryFences.getValue(it.name)) }
                else candidateSpecs.map { Triple(candidate, it, primaryFences.getValue(it.name)) }) +
                (if (first.qualifiedSnapshot != null) {
                    val (qualified, qualifiedSpecs) = load(requireNotNull(first.qualifiedTargetGeneration),
                        requireNotNull(first.qualifiedTargetBundleSha256))
                    require(qualified.recoverySourceKopia == first.qualifiedSnapshot)
                    val proof = requireNotNull(first.qualifiedCompletion).proof
                    qualifiedSpecs.map { Triple(qualified, it, proof.targetFences.getValue(it.name)) }
                } else emptyList()) + originalFunctionalSpecs.map { spec ->
                    Triple(originalFunctional, spec, stagedIsolation.fences.getValue(spec.name))
                }).sortedBy { it.second.name }
            require(frozen.map { it.second.name }.distinct().size == frozen.size)
            val (running, runningSpecs) = if (committed) candidate to candidateSpecs else source to sourceSpecs
            fun terminal(index: Int) {
                if (index == frozen.size) {
                    // New site's functional snapshot must be protected before dropping original
                    // rollback claims. The old site's selection claim is NOT retired here.
                    terminals.sortedBy { if (it.kind == "qualification") 0 else 1 }.forEach { proof ->
                        val owner = if (proof.kind == "qualification") first.targetGeneration else first.source.id
                        RecoveryReferences(base.resolve(owner).resolve("recovery-references")).retireOwned(proof)
                    }
                } else {
                    val (owner, spec, fence) = frozen[index]
                    val cold = backend(owner) as? ColdGenerationBackend ?: error("Owned target isolation unavailable")
                    cold.withFrozen(spec, fence) { terminal(index + 1) }
                }
            }
            fun close(): Unit {
                val runtime = backend(running)
                val observed = runningSpecs.map { runtime.audit(it, false) }
                require(observed.size == running.members.size && observed.zip(running.members).all { (audit, pin) ->
                    audit.name == pin.spec.name && audit.fingerprint == pin.runtimeFingerprint &&
                        audit.maintenanceId == null && pin.spec.processes.filterNot(RuntimeProcess::oneShot).all { process ->
                        audit.statuses.singleOrNull { it.id == process.id }?.state == "running"
                    }
                }) { "Owned reference closure requires actual native selected source running" }
                terminal(0)
            }
            val locks = frozen.map { it.second.name } + runningSpecs.map { it.name }
            if (runtimeBase == PrivateDeployment.BASE)
                PrivateDeployment.withOrderedNativeLocks(locks, runtimeBase, ::close)
            else close()
        }
    }
    /** A later COMMITTED owned successor retires the former site's selected functional point
     * only after the candidate site snapshot is itself ledger-protected and old source is
     * still natively fenced. External unsigned legacy bootstrap has no old claim to retire. */
    fun retirePriorSiteSelection(transactionId: String, source: ReleaseGeneration,
        successor: ReleaseGeneration, siteId: String, selected: ActiveSiteSelection) = mutating {
        source.validate(); successor.validate()
        require(selected.source == source && selected.deployment.generationId == successor.id &&
            selected.deployment.bundleSha256 == successor.bundleSha256 &&
            selected.transactionId == transactionId && selected.siteId == siteId)
        require(selected.ordinal >= 1 && !selected.fresh &&
            selected.previousHeadSha256 != "0".repeat(64)) {
            "Owned succession can only follow a selected site or signed original bootstrap"
        }
        val siteDir = ActiveSiteRegistry.BASE.resolve(ReleaseLocks.sha256(siteId.toByteArray()))
        val head = json.decodeFromString<ActiveSiteHead>(data(siteDir.resolve("head.json")).decodeToString())
        require(head.ordinal == selected.ordinal && head.revisionSha256 == ReleaseLocks.sha256(
            data(siteDir.resolve("rev-${head.ordinal}.json"))))
        val previousBytes = data(siteDir.resolve(if (head.ordinal == 1) "bootstrap.json"
            else "rev-${head.ordinal - 1}.json"))
        val priorSha = ReleaseLocks.sha256(previousBytes)
        val prior = if (head.ordinal == 1) null else
            json.decodeFromString<ActiveSiteSelection>(previousBytes.decodeToString())
        require((prior == null || prior.deployment.generationId == source.id &&
            prior.deployment.bundleSha256 == source.bundleSha256 && prior.siteId == siteId) &&
            selected.previousHeadSha256 == ReleaseLocks.sha256(json.encodeToString(
                ActiveSiteHead(head.ordinal - 1, priorSha)).toByteArray()))
        val (original, originalSpecs) = load(source.id, source.bundleSha256)
        val (candidate, candidateSpecs) = load(successor.id, successor.bundleSha256)
        require(candidate.ownedUpdate?.original == original)
        fun held(generation: String, capture: String): GenerationHeldCapture =
            json.decodeFromString<GenerationHeldCapture>(data(base.resolve(generation)
                .resolve("backups/$capture/held.json")).decodeToString()).also { it.validate() }
        val update = held(source.id, requireNotNull(candidate.ownedUpdate).snapshot.id)
        val oldSnapshot = if (prior == null) update.snapshot else held(source.id, prior.qualificationSnapshotId).snapshot
        val newSnapshot = held(successor.id, selected.qualificationSnapshotId).snapshot
        require(update.snapshot == candidate.ownedUpdate.snapshot &&
            (prior == null || oldSnapshot.id == prior.qualificationSnapshotId) &&
            newSnapshot.id == selected.qualificationSnapshotId)
        val completionPath = siteDir.resolve("${head.revisionSha256}.completed.json")
        val completion = ActivationInput(completionPath.toString(), ReleaseLocks.sha256(data(completionPath)))
        val tx = ActiveSiteRegistry.BASE.parent.resolve(transactionId)
        val transaction = json.decodeFromString<ReleaseTransactionRequest>(data(tx.resolve("request.json")).decodeToString())
        require(transaction.updatePreparation?.intent?.source == source && transaction.transactionId == transactionId)
        val priorPublication = requireNotNull(transaction.previousPublication)
        val auditPath = tx.resolve("previous-site-held.audit.json")
        val originalCold = backend(original) as? ColdGenerationBackend ?: error("No native original isolation")
        val members = originalSpecs.sortedBy { it.name }
        fun fenced(index: Int) {
            if (index != members.size) {
                val spec = members[index]
                originalCold.withFrozen(spec, update.fences.getValue(spec.name)) { fenced(index + 1) }
                return
            }
            require(candidateSpecs.map { backend(candidate).audit(it, false) }.zip(candidate.members).all { (audit, pin) ->
                audit.name == pin.spec.name && audit.fingerprint == pin.runtimeFingerprint &&
                    audit.maintenanceId == null && pin.spec.processes.filterNot(RuntimeProcess::oneShot).all { process ->
                        audit.statuses.singleOrNull { it.id == process.id }?.state == "running"
                    }
            }) { "Owned successor stopped before former site reference retirement" }
            val inspection = GenerationInspection(source.id, source.bundleSha256,
                original.memoryReservationMiB, originalSpecs.map { backend(original).audit(it, false) })
            val auditBytes = json.encodeToString(inspection).toByteArray()
            save(auditPath, auditBytes)
            val protection = RecoveryReferences(base.resolve(successor.id).resolve("recovery-references"))
                .siteSelectionEvent(siteId, head.revisionSha256, newSnapshot)
            val terminal = SiteSuccessionTerminal(transactionId = transactionId, siteId = siteId,
                source = source, successor = successor, priorRevisionSha256 = priorSha,
                successorRevisionSha256 = head.revisionSha256, oldSnapshot = oldSnapshot,
                successorSnapshot = newSnapshot, originalHeld = ActivationInput(
                    base.resolve(source.id).resolve("backups/${update.snapshot.id}/held.json").toString(), update.sha256),
                oldNativeAudit = ActivationInput(auditPath.toString(), ReleaseLocks.sha256(auditBytes)),
                priorPublication = priorPublication, successorClaimEvent = protection,
                successorCompletion = completion)
            RecoveryReferences(base.resolve(source.id).resolve("recovery-references"))
                .retireSupersededSite(terminal)
        }
        if (runtimeBase == PrivateDeployment.BASE)
            PrivateDeployment.withOrderedNativeLocks((originalSpecs + candidateSpecs).map { it.name }, runtimeBase) {
                fenced(0)
            }
        else fenced(0)
    }
    fun retireInstallReferences(transactionId: String, source: ReleaseGeneration,
        firstCapture: String, firstTarget: String, firstTargetHash: String,
        secondCapture: String, secondTarget: String, secondTargetHash: String,
        activeSite: ActivationInput, selectedTrialId: String, committedHead: String): Unit = mutating {
        source.validate()
        val first = completionProofLocked(source.id, source.bundleSha256, firstCapture, firstTarget, firstTargetHash)
        val second = completionProofLocked(source.id, source.bundleSha256, secondCapture, secondTarget, secondTargetHash)
        val heldFirst = json.decodeFromString<GenerationHeldCapture>(data(base.resolve(source.id).resolve(
            "backups/$firstCapture/held.json")).decodeToString()).also { it.validate() }
        val heldSecond = json.decodeFromString<GenerationHeldCapture>(data(base.resolve(source.id).resolve(
            "backups/$secondCapture/held.json")).decodeToString()).also { it.validate() }
        val terminal = InstallReferenceTerminal(transactionId = transactionId, source = source,
            first = heldFirst.snapshot, second = heldSecond.snapshot,
            firstCompletion = first, secondCompletion = second,
            activeSite = activeSite, committedJournalSha256 = committedHead, selectedTrialId = selectedTrialId)
        val targets = listOf(first, second).flatMap { receipt ->
            val (bundle, specs) = load(receipt.proof.target, receipt.proof.targetBundleSha256)
            val cold = backend(bundle) as? ColdGenerationBackend ?: error("Target isolation locks unavailable")
            specs.mapIndexed { index, spec -> Triple(cold, spec, receipt.proof.targetObservations[index]) }
        }.sortedBy { it.second.name }
        fun protect(index: Int) {
            if (index == targets.size) {
                RecoveryReferences(base.resolve(source.id).resolve("recovery-references")).retireInstall(terminal)
                return
            }
            val (cold, spec, prior) = targets[index]
            val fence = if (spec.name.startsWith(firstTarget + "-")) first.proof.targetFences.getValue(spec.name)
                else second.proof.targetFences.getValue(spec.name)
            cold.withFrozen(spec, fence) { current ->
                require(current == prior) { "Target isolation changed before first-install site reference protection" }
                protect(index + 1)
            }
        }
        val (selectedSource, selectedSpecs) = load(source.id, source.bundleSha256)
        fun retire(): Unit {
            val runtime = backend(selectedSource)
            require(selectedSpecs.map { runtime.audit(it, false) }.zip(selectedSource.members).all { (audit, pin) ->
                audit.name == pin.spec.name && audit.fingerprint == pin.runtimeFingerprint &&
                    audit.maintenanceId == null && pin.spec.processes.filterNot(RuntimeProcess::oneShot).all { process ->
                        audit.statuses.singleOrNull { it.id == process.id }?.state == "running"
                    }
            }) { "Selected first-install source is not natively running under retirement lock" }
            protect(0)
        }
        if (runtimeBase == PrivateDeployment.BASE)
            PrivateDeployment.withOrderedNativeLocks(targets.map { it.second.name } + selectedSpecs.map { it.name },
                runtimeBase, ::retire)
        else retire()
    }

    /** Never resumes or re-submits a snapshot. Retains leases and original backup/capture outcomes. */
    fun reconcileBackup(generation: String, expected: String, captureId: String, reconciliationId: String, priorIntentSha256: String): GenerationOutcome = mutating {
        val access = RuntimeBackupAccess(generation, captureId, expected); access.validate()
        require(reconciliationId.matches(Regex("r-[a-f0-9]{12}")) && hash.matches(priorIntentSha256))
        val root = base.resolve(generation).resolve("backups/$captureId"); directory(root)
        val original = data(root.resolve("intent.json"))
        require(ReleaseLocks.sha256(original) == priorIntentSha256 && json.decodeFromString<RuntimeBackupAccess>(original.decodeToString()) == access)
        val result = root.resolve("result.json")
        if (Files.exists(result, NOFOLLOW_LINKS)) require(!json.decodeFromString<GenerationBackupOutcome>(data(result).decodeToString()).passed) {
            "Completed backup is not interruption recovery authority"
        }
        val (bundle, _) = load(generation, expected, checkLiveInputs = false)
        save(root.resolve("reconcile-$reconciliationId.intent.json"), json.encodeToString(GenerationIntent("backup-stop-only", expected, priorIntentSha256)))
        val prior = base.resolve(generation).resolve("isolate.intent.json")
        val outcome = if (Files.exists(prior, NOFOLLOW_LINKS)) isolateLocked(generation, expected, reconciliationId,
            ReleaseLocks.sha256(data(prior)), backupRuntime(bundle, access))
        else isolateLocked(generation, expected, runtimeOverride = backupRuntime(bundle, access))
        save(root.resolve("reconcile-$reconciliationId.result.json"), json.encodeToString(outcome))
        outcome
    }

    private data class CapturedPayload(val kopia: KopiaSnapshotReceipt)
    /** Legacy verification/extraction remains supported; new production storage belongs exclusively to Kopia. */
    fun capture(generation: String, expected: String, captureId: String,
        custody: Path = Path.of("/mnt/media/p0-v3/generation-custody")): GenerationCaptureOutcome {
        require(id.matches(generation) && hash.matches(expected) && captureId.matches(Regex("cap-[a-f0-9]{12}")))
        require(custody.isAbsolute && custody.normalize() == custody)
        error("New production backups require Kopia; historical capsule verification and extraction remain available")
    }
    fun captureKopia(inventory: AcquiredInventory, generation: String, expected: String, captureId: String,
        custody: Path = Path.of("/mnt/media/p0-v3/kopia-custody"), store: GenerationSnapshotStore? = null): KopiaCaptureOutcome = mutating {
        val source = load(generation, expected).first
        // The historical cold backend requires DIRECT_PODMAN_V1 and its native
        // runtime.jobs ledger. A successful Quadlet serve ACK is NOT that ledger.
        // Reject before beginCapture creates an irreversible Kopia pending fence;
        // Quadlet sources need a separate systemd-owned cold capture/import path.
        GenerationColdCaptureAdmission.requireSupported(source)
        require(!Files.exists(base.resolve(generation).resolve("kopia-store/snapshot.pending.json"), NOFOLLOW_LINKS)) {
            "Uncertain Kopia snapshot retained; no new capture namespace or resubmission"
        }
        // Exact supported cohort before repository initialization, custody or native worker effects.
        FoundationRestore.bundle(source, inventory, if (generation == "q-000000000000") "q-111111111111" else "q-000000000000",
            "0".repeat(64), ColdRestoreCohort.WHOLE_RELEASE)
        val access = RuntimeBackupAccess(generation, captureId, expected).also { it.validate() }
        val pending = RecoveryReferenceOperations.beginCapture(base, access, "capture", captureId)
        val snapshot = captureLocked(generation, expected, captureId, custody,
            store ?: KopiaGenerationStore.real(inventory, source.request.store)).kopia
        RecoveryReferenceOperations.bindCaptured(base, pending, snapshot)
        KopiaCaptureOutcome(captureId, expected, true, snapshot)
    }
    private fun checkQuadletCaptureProjection(source: GenerationBundle, inventory: AcquiredInventory) {
        val generation = source.request.id
        val pin = source.members.single()
        val principal = quadletPrincipalBaoPhase(source, pin) == FragmentPhase.INSTALL
        if (principal && source.request.rssPlan != null) {
            QualificationCanonicalTopology.require(source, principalHost = true)
            val root = base.resolve(generation)
            GenerationRssOperations(base, rssSchedule).requireNeverEnrolledCapture(root)
            require("controller/rss/state/rss-state.json" in RssControllerPayloads.capture(root, linkedMapOf())) {
                "Private Quadlet capture lacks original RSS controller state"
            }
        }
        val managed = source.request.managedLanes?.takeIf { principal }
        val originalManifest = managed?.native?.manifest?.let { input ->
            ReleasePrivateFiles.read(Path.of(input.path), 1048576).also {
                require(ReleaseLocks.sha256(it) == input.sha256) { "Original managed manifest changed" }
            }
        }
        FoundationRestore.bundle(source, inventory,
            if (generation == "q-000000000000") "q-111111111111" else "q-000000000000",
            "0".repeat(64), ColdRestoreCohort.WHOLE_RELEASE, RuntimeStore.CANONICAL_V2,
            managedSourceManifest = originalManifest,
            targetManagedImage = managed?.let { requireNotNull(it.native.imageArchive) },
            targetControllerSha256 = if (principal) pin.spec.fragmentBinding?.controllerSha256 else null)
    }

    /** Read-only original-state and pinned backup-artifact preflight. Capture
     * rechecks these conditions before its first original intent and effect.
     */
    fun auditQuadletCapture(inventory: AcquiredInventory, generation: String, expected: String): GenerationInspection =
        RecoveryDeadline.within { GenerationRssOperations(base, rssSchedule).withExclusion { locked {
            val (source, specs) = load(generation, expected)
            require(source.request.store == RuntimeStore.CANONICAL_V2 && source.ownership != null &&
                specs.size == 1 && specs.single().executionBackend == RuntimeExecutionBackend.QUADLET_V2 &&
                !Files.exists(base.resolve(generation).resolve("kopia-store/snapshot.pending.json"), NOFOLLOW_LINKS))
            checkQuadletCaptureProjection(source, inventory)
            val kopia = inventory.images.single { it.product == "kopia" }
            val observed = PrivateRootfulCommands(35, RuntimeStore.CANONICAL_V2).run(listOf("image", "inspect", kopia.pinnedImage))
            require(observed.exitCode == 0 && observed.output.toByteArray().size in 1..65536)
            val image = json.parseToJsonElement(observed.output).jsonArray.single().jsonObject
            require(image.getValue("Id").jsonPrimitive.content.removePrefix("sha256:") == kopia.imageId &&
                image.getValue("Digest").jsonPrimitive.content == kopia.selectedManifestDigest) {
                "Pinned legacy-store Kopia worker image changed"
            }
            val terminal = requireNotNull(RuntimeQuadletCapacityTerminal.read(base.resolve(generation), source, expected))
            val audit = RuntimeQuadletColdCapture(base.resolve(generation), source, expected, runtimeBase)
                .audit(specs.single(), false)
            require(audit.maintenanceId == terminal.fenceId)
            specs.single().volumes.forEach { ColdVolumeExport.rootMetadata(specs.single(), it, base.resolve(generation)) }
            GenerationInspection(generation, expected, source.memoryReservationMiB, listOf(audit))
        } } }
    private data class PortableCaptureInputs(val selected: PortableOwnedInstall, val terminal: PortableOwnerTerminal,
        val requireQuiescent: () -> PortableOwnerTerminal, val capacity: GenerationCapacity,
        val ciPayloads: (Path) -> Map<String,Path>)

    fun capturePortableKopia(expected: String, episode: String, captureId: String): KopiaCaptureOutcome =
        RecoveryDeadline.within { holdingPortableSite {
            require(captureId.matches(Regex("cap-[a-f0-9]{12}")))
            val selected = requireNotNull(portableInstall)
            val context = selected.context
            // A retained but incomplete STOP is immediately disqualifying. This is only
            // a journal preflight under site exclusion, not the authoritative native
            // quiescence check under the additional member lock below.
            val journal = PortableOwnerEpisodes.list(context.generationRoot).lastOrNull()?.let { entry ->
                require(entry.episode.episodeId == episode && entry.episode.binding == context.binding &&
                    entry.episode.bundleSha256 == expected && !entry.episode.recovered) { "Foreign original capture episode" }
                PortableOwnerEpisodes.predecessor(entry)
            }
            val (bundle,specs) = load(context.generation,expected)
            PrivateDeployment.withOrderedNativeLocks(listOf(context.member),runtimeBase) {
                val lifecycle = PortableRetainedLifecycle.open(selected,bundle,expected)
                val ci = PortableForgejoCi.open(selected.host,selected.release,bundle)
                val managed = PortableManagedRuntime.open(selected.host,selected.release,bundle)
                val terminal = lifecycle.requireQuiescent(episode)
                val capacity = PortableCapacityAdmission.admitCapture(selected.host,bundle,terminal,
                    GenerationResources(1024,PortableCapacityAdmission.recoveryScratchMiB(bundle.request,4),3),selected::requireCohortBundle)
                val predecessor = lifecycle.predecessor(episode)
                require(predecessor == journal && PortableOwnerMailbox.real(selected.host,expected).terminal(episode).proofSha256 == predecessor.terminalSha256)
                fun requireQuiescent(): PortableOwnerTerminal = lifecycle.requireQuiescent(episode).also { require(it == terminal) }
                val backend = RuntimeQuadletColdCapture.portable(context,bundle,expected,::requireQuiescent)
                require(backend.audit(specs.single(),false).maintenanceId == terminal.fenceId)
                ci.requireQuiescent(episode)
                managed.requireQuiescent(episode)
                val root = context.generationRoot
                val intent = root.resolve("quadlet-kopia-$captureId.intent.json")
                require(listOf(intent,root.resolve("kopia-captures/$captureId"),root.resolve("kopia-store/snapshot.pending.json"))
                    .all { Files.notExists(it,NOFOLLOW_LINKS) }) { "Original capture already attempted; never replay" }
                save(intent,json.encodeToString(mapOf("generation" to context.generation,"bundleSha256" to expected,
                    "captureId" to captureId,"episode" to episode,"terminalSha256" to predecessor.terminalSha256,
                    "backend" to "portable-quadlet-cold-cid-v1")))
                val access = RuntimeBackupAccess(context.generation,captureId,expected).also { it.validate() }
                val pending = RecoveryReferenceOperations.beginCapture(base,access,"capture",captureId)
                val store = KopiaGenerationStore.portable(context,selected.release.inventory,deadline = RecoveryDeadline.observedUtcDeadline())
                val portable = PortableCaptureInputs(selected,terminal,::requireQuiescent,capacity) { destination ->
                    val originalCi = ci.capture(episode,destination)
                    val savedPane = managed.captureSavedPane(episode,destination.parent.resolve("portable-saved-pane.json"))
                    originalCi + (PortableManagedRuntime.SAVED_RECOVERY_FILE to savedPane)
                }
                val result = captureLocked(context.generation,expected,captureId,context.custodyRoot.resolve("kopia"),store,
                    backend,mapOf(context.member to terminal.fenceId),portable = portable).kopia
                requireQuiescent()
                RecoveryReferenceOperations.bindCaptured(base,pending,result)
                KopiaCaptureOutcome(captureId,expected,true,result)
            }
        } }

    /** A local decrypt/readback of an existing snapshot is its own one-use operation. */
    fun verifyPortableKopia(expected: String, episode: String, captureId: String,
        verificationId: String): GenerationRecoveryCheck = RecoveryDeadline.within { holdingPortableSite {
        require(captureId.matches(Regex("cap-[a-f0-9]{12}")) && verificationId.matches(Regex("ver-[a-f0-9]{12}")))
        val selected = requireNotNull(portableInstall)
        val context = selected.context
        val (bundle, specs) = load(context.generation,expected)
        PrivateDeployment.withOrderedNativeLocks(listOf(context.member),runtimeBase) {
            val snapshot = RecoveryReferenceOperations.receipt(base,context.generation,expected,captureId)
            val lifecycle = PortableRetainedLifecycle.open(selected,bundle,expected)
            val terminal = lifecycle.requireQuiescent(episode)
            PortableCapacityAdmission.admitVerify(selected.host,bundle,terminal,
                GenerationResources(1024,PortableCapacityAdmission.recoveryScratchMiB(bundle.request,2),3),selected::requireCohortBundle)
            val predecessor = lifecycle.predecessor(episode)
            require(PortableOwnerMailbox.real(selected.host,expected).terminal(episode).proofSha256 == predecessor.terminalSha256)
            val cold = RuntimeQuadletColdCapture.portable(context,bundle,expected) { lifecycle.requireQuiescent(episode) }
            require(cold.audit(specs.single(),false).maintenanceId == terminal.fenceId)
            val root = context.generationRoot
            val verifications = root.resolve("kopia-verifications")
            if (Files.notExists(verifications,NOFOLLOW_LINKS)) {
                Files.createDirectory(verifications,PosixFilePermissions.asFileAttribute(privateDir))
                FileChannel.open(root,READ).use { it.force(true) }
            }
            directory(verifications)
            val operation = Files.createDirectory(verifications.resolve(verificationId),PosixFilePermissions.asFileAttribute(privateDir))
            FileChannel.open(verifications,READ).use { it.force(true) }
            save(operation.resolve("verify.intent.json"),json.encodeToString(mapOf(
                "generation" to context.generation,"bundleSha256" to expected,"captureId" to captureId,
                "snapshotId" to snapshot.snapshotId,"snapshotReceiptSha256" to KopiaGenerationStore.receiptHash(snapshot),
                "episode" to episode,"terminalSha256" to predecessor.terminalSha256)))
            RecoveryReferenceOperations.protect(base,snapshot,"unknown",verificationId)
            val recovered = operation.resolve("recovered")
            KopiaGenerationStore.portable(context,selected.release.inventory,deadline = RecoveryDeadline.observedUtcDeadline())
                .restore(root.resolve("kopia-store/repository"),context.custodyRoot.resolve("kopia/${context.generation}.env"),
                    operation,snapshot,recovered)
            val checked = GenerationRecovery.validateKopia(recovered,snapshot,portable = context)
            require(checked.bundle == bundle && checked.manifest.quadletSources.single().let {
                it.member == context.member && it.terminalSha256 == predecessor.terminalSha256
            } && !checked.check.runtimeImported && !checked.check.functionalRestoreVerified)
            require(lifecycle.requireQuiescent(episode) == terminal)
            save(operation.resolve("verify.result.json"),json.encodeToString(checked.check))
            checked.check
        }
    } }

    private fun checkedPortableCapture(source: PortableOwnedInstall, bundle: GenerationBundle, expected: String,
        captureId: String, verificationId: String, terminal: PortableOwnerTerminal): Pair<KopiaSnapshotReceipt,RecoveredGeneration> {
        require(captureId.matches(Regex("cap-[a-f0-9]{12}")) && verificationId.matches(Regex("ver-[a-f0-9]{12}")))
        val context = source.context
        source.host.requireOwnerLocks()
        val snapshot = RecoveryReferenceOperations.receipt(base,context.generation,expected,captureId)
        val operation = context.generationRoot.resolve("kopia-verifications/$verificationId")
        val checked = GenerationRecovery.validateKopia(operation.resolve("recovered"),snapshot,portable = context)
        val terminalHash = ReleaseLocks.sha256(PortableOwnerEpisodes.json.encodeToString(terminal).encodeToByteArray())
        val intent = json.decodeFromString<Map<String,String>>(data(operation.resolve("verify.intent.json")).decodeToString())
        require(checked.bundle == bundle && checked.check == json.decodeFromString<GenerationRecoveryCheck>(
            data(operation.resolve("verify.result.json")).decodeToString()) && !checked.check.runtimeImported &&
            !checked.check.functionalRestoreVerified && checked.manifest.controllerFiles.containsAll(
                PortableForgejoCi.RECOVERY_FILES + PortableManagedRuntime.SAVED_RECOVERY_FILE) &&
            intent == mapOf("generation" to context.generation,"bundleSha256" to expected,"captureId" to captureId,
                "snapshotId" to snapshot.snapshotId,"snapshotReceiptSha256" to KopiaGenerationStore.receiptHash(snapshot),
                "episode" to terminal.episode.episodeId,"terminalSha256" to terminalHash) &&
            checked.manifest.quadletSources.single().let { it.member == context.member && it.terminalSha256 == terminalHash }) {
            "Independent original snapshot verification or stopped episode changed"
        }
        return snapshot to checked
    }

    /** Imports only a same-site authenticated original. No product or sidecar START here. */
    fun importPortableKopia(expected: String, episode: String, captureId: String,
        verificationId: String, target: PortableOwnedInstall): GenerationOutcome = RecoveryDeadline.within { holdingPortableSite {
        val source = requireNotNull(portableInstall)
        val original = source.context
        val selected = target.context
        require(selected == PortablePrivateRoutes.originalContext(original,selected.generation) &&
            selected.generation != original.generation && selected.member != original.member &&
            target.release.controllerSha256 == source.release.controllerSha256)
        val (bundle,originals) = load(original.generation,expected)
        val root = selected.generationRoot
        require(listOf(root,selected.memberRoot,selected.memberBase.resolve("${selected.member}.json"),selected.sourceRoot)
            .all { Files.notExists(it,NOFOLLOW_LINKS) }) { "Target run already reserved; never import around an uncertain attempt" }
        lateinit var stopped: PortableOwnerTerminal
        val (projected, provenance) = PrivateDeployment.withOrderedNativeLocks(listOf(original.member),runtimeBase) {
            val lifecycle = PortableRetainedLifecycle.open(source,bundle,expected)
            stopped = lifecycle.requireQuiescent(episode)
            val predecessor = lifecycle.predecessor(episode)
            require(PortableOwnerMailbox.real(source.host,expected).terminal(episode).proofSha256 == predecessor.terminalSha256)
            val (snapshot,checked) = checkedPortableCapture(source,bundle,expected,captureId,verificationId,stopped)
            val managedManifest = checked.manifest.files.single { it.name == "managed/source-manifest.toml" }
            val material = ReleasePrivateFiles.read(checked.root.resolve(managedManifest.name),1048576)
            require(material.size.toLong() == managedManifest.bytes && ReleaseLocks.sha256(material) == managedManifest.sha256)
            val projection = FoundationRestore.bundle(bundle,target.release.inventory,selected.generation,KopiaGenerationStore.receiptHash(snapshot),
                ColdRestoreCohort.WHOLE_RELEASE,RuntimeStore.CANONICAL_V2,managedSourceManifest = material,
                targetManagedImage = target.release.image("worklane-image"),targetControllerSha256 = target.release.controllerSha256,
                sourceContext = original,portableRelease = target.release).copy(recoverySourceArchiveSha256 = null,recoverySourceKopia = snapshot)
            target.requireBoundBundle(projection)
            PortableCapacityAdmission.admitRestoreImport(target.host,projection.request,projection.members.map { it.spec },
                source.host,bundle,stopped,GenerationResources(1024,PortableCapacityAdmission.recoveryScratchMiB(bundle.request,3),3),
                target::requireCohortBundle)
            projection to (snapshot to checked)
        }
        val (snapshot,checked) = provenance
        val pin = projected.members.single()
        val spec = pin.spec
        val bytes = json.encodeToString(projected).encodeToByteArray()
        val digest = ReleaseLocks.sha256(bytes)
        val terminalHash = ReleaseLocks.sha256(PortableOwnerEpisodes.json.encodeToString(stopped).encodeToByteArray())
        RecoveryReferenceOperations.protect(base,snapshot,"import",selected.generation)
        Files.createDirectory(root,PosixFilePermissions.asFileAttribute(privateDir))
        FileChannel.open(base,READ).use { it.force(true) }
        save(root.resolve("import.intent.json"),json.encodeToString(mapOf("action" to "quadlet-cold-import-v1",
            "source" to original.generation,"sourceBundleSha256" to expected,"targetBundleSha256" to digest,
            "captureId" to captureId,"verificationId" to verificationId,"snapshotId" to snapshot.snapshotId,
            "sourceEpisode" to episode,"sourceTerminalSha256" to terminalHash)))
        save(root.resolve("bundle.json"),bytes)
        save(root.resolve("recovery.source.json"),json.encodeToString(snapshot))
        save(root.resolve("recovery.check.json"),json.encodeToString(checked.check))
        try {
            // Namespace preparation takes its own target lock. No physical import or release
            // of the original fence can run here. Keep site/RSS exclusion across the handover.
            RuntimePreparation.preparePortable(spec,selected) {
                pin.inputHashes.mapValues { (name,hash) ->
                    val archived = data(checked.root.resolve("${original.member}/inputs/$name"))
                    require(ReleaseLocks.sha256(archived) == hash) { "Original input changed before target preparation" }
                    archived.decodeToString(throwOnInvalidSequence = true)
                }
            }
            PrivateDeployment.withOrderedNativeLocks(listOf(original.member,selected.member),runtimeBase) {
                val lifecycle = PortableRetainedLifecycle.open(source,bundle,expected)
                require(lifecycle.requireQuiescent(episode) == stopped)
                val cold = RuntimeQuadletColdCapture.portable(original,bundle,expected) { lifecycle.requireQuiescent(episode) }
                require(cold.audit(originals.single(),false).maintenanceId == stopped.fenceId)
                require(GenerationRuntime.realPortable(target).pin(pin.member).first == pin)
                target.requireSelectedImages(spec)
                RuntimeQuadletPreflight.verifyPortable(spec,target.host)
                RuntimeQuadletInstaller(host = target.host).install(root,selected.generation,digest,spec)
                RuntimeQuadletResources.portable(target.host).provision(spec,pin.runtimeFingerprint,pin.inputHashes)
                val fence = RuntimeMaintenance.create(selected.memberRoot,pin.runtimeFingerprint,"restore",null)
                save(root.resolve("quadlet-import-fence.result.json"),json.encodeToString(fence))
                val paths = spec.volumes.associate { it.id to "${original.member}/volumes/${it.id}.tar" }
                val hashes = paths.mapValues { (_,name) -> checked.manifest.volumes.singleOrNull { it.name == name }?.sha256
                    ?: checked.manifest.files.single { it.name == name }.sha256 }
                val readback = Files.createDirectory(root.resolve("native-volume-readback"),PosixFilePermissions.asFileAttribute(privateDir))
                FileChannel.open(root,READ).use { it.force(true) }
                val imports = RuntimeQuadletColdImport.portable(selected).importVolumes(spec,pin.runtimeFingerprint,
                    paths.mapValues { (_,name) -> checked.root.resolve(name) },hashes,readback,original = original,expectedFence = fence.id)
                save(root.resolve("quadlet-import-member.result.json"),json.encodeToString(imports))
                RecoveryControllerPayloads.restore(checked,root)
                GenerationManagedComponents.importPortableRecovered(bundle,projected,checked.manifest,checked.root,original,target)
                PortableForgejoCi.stageRecovered(target.host,target.release,bundle,projected,checked.manifest,checked.root)
                require(lifecycle.requireQuiescent(episode) == stopped &&
                    RuntimeMaintenance.read(selected.memberRoot,pin.runtimeFingerprint) == fence)
                save(root.resolve("stage.intent.json"),json.encodeToString(GenerationIntent("restore-import",digest)))
                GenerationOutcome("restore-import",digest,true,fences = mapOf(selected.member to fence.id)).also {
                    save(root.resolve("import.result.json"),json.encodeToString(it))
                }
            }
        } catch (failure: Exception) {
            val interrupted = Thread.interrupted() || failure is InterruptedException
            try {
                save(root.resolve("import.failure.observation.json"),json.encodeToString(GenerationOutcome(
                    "restore-import",digest,false,failure.javaClass.name)))
            } catch (record: Exception) { failure.addSuppressed(record) }
            finally { if (interrupted) Thread.currentThread().interrupt() }
            throw failure
        }
    } }

    /** First isolated recovered owner. CI registration/queue is verified without a
     * poller; saved Worklane/TUIOS state is restarted without a live Pi broker. */
    fun servePortableRecovered(expected: String, episode: String,
        onReady: (PortableEpisodeReady) -> Unit = {}): PortableEpisodeTerminal = holdingPortableSite {
        val target = requireNotNull(portableInstall)
        val context = target.context
        val (bundle,specs) = load(context.generation,expected)
        val snapshot = requireNotNull(bundle.recoverySourceKopia) { "RESTORE needs a completed original import" }
        val spec = specs.single()
        val sourceContext = PortablePrivateRoutes.originalContext(context,snapshot.generation)
        val source = PortableOwnedInstall.open(sourceContext,target.controllerJar)
        val sourceBundle = realPortable(source).load(sourceContext.generation,snapshot.bundleSha256).first
        val intent = json.decodeFromString<Map<String,String>>(data(context.generationRoot.resolve("import.intent.json")).decodeToString())
        val sourceEpisode = intent.getValue("sourceEpisode")
        val verificationId = intent.getValue("verificationId")
        PrivateDeployment.withRetainedNativeLocks(listOf(sourceContext.member,context.member),runtimeBase) {
            require(load(context.generation,expected) == (bundle to specs))
            val original = PortableRetainedLifecycle.open(source,sourceBundle,snapshot.bundleSha256)
            val stopped = original.requireQuiescent(sourceEpisode)
            val predecessor = original.predecessor(sourceEpisode)
            require(intent["sourceTerminalSha256"] == predecessor.terminalSha256 &&
                PortableOwnerMailbox.real(source.host,snapshot.bundleSha256).terminal(sourceEpisode).proofSha256 == predecessor.terminalSha256)
            val (receipt,checked) = checkedPortableCapture(source,sourceBundle,snapshot.bundleSha256,snapshot.id,verificationId,stopped)
            require(receipt == snapshot && checked.check == json.decodeFromString<GenerationRecoveryCheck>(
                data(context.generationRoot.resolve("recovery.check.json")).decodeToString()))
            require(PortableOwnerEpisodes.list(context.generationRoot).isEmpty()) {
                "Recovered owner already attempted; restart of isolated CI/saved state is not admitted"
            }
            PortableCapacityAdmission.admitRecoveredStart(target.host,bundle,target::requireCohortBundle)
            target.requireSelectedImages(spec)
            target.requireOriginalInstalledUnits(bundle,expected)
            val saved = PortableManagedRuntime.openSaved(target.host,target.release,sourceBundle,bundle,checked.manifest,checked.root)
            val lifecycle = PortableRetainedLifecycle.openRecovered(target,bundle,expected) {
                target.requireCompletedPortableImport(it,expected)
            }
            val mailbox = PortableOwnerMailbox.real(target.host,expected)
            val manifest = CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(spec.fragmentBinding))
            val routes = PortablePrivateRoutes.from(context)
            val originalCa = QuadletColdEvidence.originalCaddyCa(checked)
            val ca = CanonicalCaddyInternalCaCustody.portable(context,bundle,expected,manifest,originalCa = originalCa)
            val leaves = CanonicalCaddyServedLeafReadback.portable(context,bundle,expected,manifest,originalCa = originalCa)
            val hosts = CanonicalPrivateIngressTrust.project(manifest,spec,routes).keys
            val readinessHosts = listOf("auth","forgejo","api").map(routes::host)
            require(hosts.containsAll(readinessHosts)) { "Restored graph lacks an original identity or CI route" }
            fun recheckOriginal() { require(original.requireQuiescent(sourceEpisode) == stopped) }
            fun verifyCi() = PortableForgejoCi.requireRecoveredNonPolling(target.host,target.release,bundle,episode)
            fun verifyReady(): String = RecoveryDeadline.within(240_000L) {
                val ready = lifecycle.requireReady(episode)
                ca.verify()
                readinessHosts.forEach(leaves::verify)
                require(!verifyCi().pollingEnabled)
                saved.requireReady(episode)
                recheckOriginal()
                ReleaseLocks.sha256(PortableOwnerEpisodes.json.encodeToString(ready).encodeToByteArray())
            }
            val hooks = PortableRetainedHooks(beforeProcessStart = { process ->
                target.host.requireOwnerLocks()
                source.host.requireOwnerLocks()
                if (process.id == "forgejo") require(!PortableForgejoCi.verifyRecoveredNonPolling(
                    target.host,target.release,bundle,episode).pollingEnabled)
            },afterPrincipalBaoReadiness = { phase ->
                require(phase == FragmentPhase.RESTORE)
                GenerationBaoColdRestore.startAfterImportedBao(bundle,expected,target.controllerLauncher)
            },afterMainReady = {
                RecoveryDeadline.within {
                    ca.record()
                    leaves.record(hosts)
                    require(!verifyCi().pollingEnabled)
                    saved.start(episode)
                    saved.requireReady(episode)
                }
            },beforeStop = {
                RecoveryDeadline.within {
                    saved.stop(episode)
                    saved.requireQuiescent(episode)
                    require(!verifyCi().pollingEnabled)
                }
            })
            runRetainedPortableOwner(target,bundle,expected,episode,mailbox,lifecycle,null,hooks,
                PortableServingScope.ISOLATED_RESTORE_CI_NONPOLLING,::verifyReady,onReady) {
                saved.requireQuiescent(episode)
                require(!verifyCi().pollingEnabled)
                recheckOriginal()
            }
        }
    }

    /** New-production Kopia on the ORIGINAL stopped Quadlet CIDs. The backup
     * worker uses a separately pinned, networkless container in the canonical
     * store; application processes remain exclusively in systemd units.
     */
    fun captureQuadletKopia(inventory: AcquiredInventory, generation: String, expected: String, captureId: String,
        custody: Path = Path.of("/mnt/media/p0-v3/kopia-custody"), store: GenerationSnapshotStore? = null): KopiaCaptureOutcome = mutating {
        require(captureId.matches(Regex("cap-[a-f0-9]{12}")) &&
            inventory.images.map { it.product }.toSet().containsAll(setOf("postgres-timescale", "forgejo", "kopia")))
        auditQuadletCapture(inventory, generation, expected)
        val (source, specs) = load(generation, expected)
        require(source.request.store == RuntimeStore.CANONICAL_V2 && source.ownership != null &&
            source.members.size == 1 && specs.single().executionBackend == RuntimeExecutionBackend.QUADLET_V2 &&
            !Files.exists(base.resolve(generation).resolve("kopia-store/snapshot.pending.json"), NOFOLLOW_LINKS)) {
            "Original Quadlet source or Kopia attempt is not uniquely recoverable"
        }
        checkQuadletCaptureProjection(source, inventory)
        val root = base.resolve(generation)
        val terminal = requireNotNull(RuntimeQuadletCapacityTerminal.read(root, source, expected)) {
            "Quadlet cold capture requires its separate exact-CID terminal observation"
        }
        val backend = RuntimeQuadletColdCapture(root, source, expected, runtimeBase)
        backend.audit(specs.single(), false) // Entire original cohort, fence and CIDs before any pending operation.
        val access = RuntimeBackupAccess(generation, captureId, expected).also { it.validate() }
        val intent = root.resolve("quadlet-kopia-$captureId.intent.json")
        require(!Files.exists(intent, NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("kopia-captures/$captureId"), NOFOLLOW_LINKS)) {
            "Original Quadlet Kopia capture exists; never resubmit an uncertain effect"
        }
        save(intent, json.encodeToString(mapOf("generation" to generation, "bundleSha256" to expected,
            "captureId" to captureId, "terminalSha256" to ReleaseLocks.sha256(data(root.resolve("quadlet-capacity.terminal.json"))),
            "workerStore" to RuntimeStore.CANONICAL_V2.name, "backend" to "quadlet-cold-cid-v1")))
        val pending = RecoveryReferenceOperations.beginCapture(base, access, "capture", captureId)
        val snapshot = withMatrixLease(MatrixLeaseContext("CAPTURE",generation,expected,null,emptySet())) {
            captureLocked(generation, expected, captureId, custody,
                store ?: KopiaGenerationStore.real(inventory, RuntimeStore.CANONICAL_V2), backend,
                mapOf(specs.single().name to terminal.fenceId), quadletSource = terminal).kopia
        }
        RecoveryReferenceOperations.bindCaptured(base, pending, snapshot)
        KopiaCaptureOutcome(captureId, expected, true, snapshot)
    }
    /** Authenticated Kopia payload extraction into fresh private scratch only.
     * No target resources, application process, functional readback or original
     * initializer can run through this verification operation.
     */
    fun verifyQuadletKopia(inventory: AcquiredInventory, generation: String, expected: String,
        captureId: String, verificationId: String,
        custody: Path = Path.of("/mnt/media/p0-v3/kopia-custody"), store: GenerationSnapshotStore? = null): GenerationRecoveryCheck = mutating {
        require(captureId.matches(Regex("cap-[a-f0-9]{12}")) &&
            verificationId.matches(Regex("ver-[a-f0-9]{12}")))
        val (source, specs) = load(generation, expected)
        require(source.request.store == RuntimeStore.CANONICAL_V2 && source.ownership != null &&
            specs.single().executionBackend == RuntimeExecutionBackend.QUADLET_V2)
        val snapshot = RecoveryReferenceOperations.receipt(base, generation, expected, captureId)
        val root = base.resolve(generation)
        val terminal = requireNotNull(RuntimeQuadletCapacityTerminal.read(root, source, expected))
        val observed = RuntimeQuadletColdCapture(root, source, expected, runtimeBase).audit(specs.single(), false)
        require(observed.maintenanceId == terminal.fenceId)
        val verifications = root.resolve("kopia-verifications")
        if (!Files.exists(verifications, NOFOLLOW_LINKS)) {
            Files.createDirectory(verifications, PosixFilePermissions.asFileAttribute(privateDir))
            FileChannel.open(root, READ).use { it.force(true) }
        }
        directory(verifications)
        val operation = verifications.resolve(verificationId)
        Files.createDirectory(operation, PosixFilePermissions.asFileAttribute(privateDir))
        FileChannel.open(verifications, READ).use { it.force(true) }
        save(operation.resolve("verify.intent.json"), json.encodeToString(mapOf(
            "generation" to generation, "bundleSha256" to expected, "captureId" to captureId,
            "snapshotId" to snapshot.snapshotId, "snapshotReceiptSha256" to KopiaGenerationStore.receiptHash(snapshot),
            "terminalSha256" to ReleaseLocks.sha256(data(root.resolve("quadlet-capacity.terminal.json"))),
            "workerStore" to RuntimeStore.CANONICAL_V2.name)))
        RecoveryReferenceOperations.protect(base, snapshot, "unknown", verificationId)
        val recovered = operation.resolve("recovered")
        (store ?: KopiaGenerationStore.real(inventory, RuntimeStore.CANONICAL_V2)).restore(
            root.resolve("kopia-store/repository"), custody.resolve("$generation.env"), operation, snapshot, recovered)
        val checked = GenerationRecovery.validateKopia(recovered, snapshot)
        require(checked.bundle == source && checked.manifest.quadletSources.size == 1 &&
            checked.manifest.quadletSources.single().member == specs.single().name &&
            checked.check.generation == generation && checked.check.kopiaSnapshotId == snapshot.snapshotId &&
            !checked.check.runtimeImported && !checked.check.functionalRestoreVerified) {
            "Recovered Quadlet state or original initializer proof differs"
        }
        save(operation.resolve("verify.result.json"), json.encodeToString(checked.check))
        checked.check
    }
    /** Read-only diagnosis of the first failed volume import; NEVER retries an
     * import, metadata modification, unit start or failed generation stage.
     */
    fun auditFailedQuadletImport(target: String, expected: String, volumeId: String): String =
        RecoveryDeadline.within { locked {
            val (bundle, specs) = load(target, expected)
            val spec = specs.single()
            val volume = spec.volumes.single { it.id == volumeId }
            val root = base.resolve(target)
            val result = json.decodeFromString<GenerationOutcome>(data(root.resolve("import.result.json")).decodeToString())
            require(!result.passed && result.bundleSha256 == expected &&
                Files.exists(root.resolve("quadlet-import-$volumeId.intent.json"), NOFOLLOW_LINKS) &&
                !Files.exists(root.resolve("quadlet-import-$volumeId.result.json"), NOFOLLOW_LINKS) &&
                !Files.exists(root.resolve("stage.intent.json"), NOFOLLOW_LINKS))
            val fence = RuntimeMaintenance.read(runtimeBase.resolve(spec.name), bundle.members.single().runtimeFingerprint)
            require(fence?.reason == "restore")
            val importIntent = json.parseToJsonElement(data(root.resolve("import.intent.json")).decodeToString()).jsonObject
            val source = requireNotNull(importIntent["source"]).jsonPrimitive.content
            val verificationId = requireNotNull(importIntent["verificationId"]).jsonPrimitive.content
            val snapshot = requireNotNull(bundle.recoverySourceKopia)
            require(source == snapshot.generation && verificationId.matches(Regex("ver-[a-f0-9]{12}")))
            val sourceMember = load(source, snapshot.bundleSha256).first.members.single().spec.name
            val archive = base.resolve(source).resolve(
                "kopia-verifications/$verificationId/recovered/$sourceMember/volumes/$volumeId.tar")
            val entries = VolumeTar.inspect(archive, volume.userId,
                volume.mappedOwners.map { it.userId to it.groupId }.toSet())
            ColdVolumeMetadata().auditTree(spec, volume, entries)
            "read-only native import metadata preflight passed for ${entries.size} entries; original import remains failed"
        } }
    /** Read-only compiled target, protected source and native artifact admission.
     * This is not an import intent, installation ACK or functional restore.
     */
    fun auditQuadletImport(inventory: AcquiredInventory, source: String, sourceBundle: String,
        captureId: String, verificationId: String, target: String, controllerHash: String): String =
        RecoveryDeadline.within { locked {
            require(id.matches(source) && id.matches(target) && source != target &&
                captureId.matches(Regex("cap-[a-f0-9]{12}")) &&
                verificationId.matches(Regex("ver-[a-f0-9]{12}")) && controllerHash.matches(hash))
            val (original, specs) = load(source, sourceBundle)
            require(original.ownership != null && specs.size == 1 &&
                specs.single().executionBackend == RuntimeExecutionBackend.QUADLET_V2)
            val snapshot = RecoveryReferenceOperations.receipt(base, source, sourceBundle, captureId)
            val sourceRoot = base.resolve(source)
            val terminal = requireNotNull(RuntimeQuadletCapacityTerminal.read(sourceRoot, original, sourceBundle))
            require(RuntimeQuadletColdCapture(sourceRoot, original, sourceBundle, runtimeBase)
                .audit(specs.single(), false).maintenanceId == terminal.fenceId)
            val verified = GenerationRecovery.validateKopia(sourceRoot.resolve(
                "kopia-verifications/$verificationId/recovered"), snapshot)
            require(verified.bundle == original && verified.check == json.decodeFromString<GenerationRecoveryCheck>(
                data(sourceRoot.resolve("kopia-verifications/$verificationId/verify.result.json")).decodeToString()))
            if (quadletKopiaImportCohort(original) == ColdRestoreCohort.WHOLE_RELEASE) {
                val evidence = verified.manifest.quadletSources.single()
                require(evidence.member == specs.single().name && evidence.terminalSha256 ==
                    ReleaseLocks.sha256(data(sourceRoot.resolve("quadlet-capacity.terminal.json"))))
            }
            PinnedBackupController.verifyDistribution(Path.of(
                "/mnt/media/p0-v3/runtime-supervision/releases/$controllerHash"), controllerHash, "p0-v3-platform")
            val projected = projectQuadletKopiaImport(inventory, verified, snapshot, target, controllerHash)
            require(projected.members.size == 1 && projected.members.single().spec.processes.none { it.oneShot } &&
                !Files.exists(base.resolve(target), NOFOLLOW_LINKS) &&
                !Files.exists(runtimeBase.resolve(projected.members.single().spec.name), NOFOLLOW_LINKS))
            admit(projected)
            RuntimeQuadletPreflight.verify(projected.members.single().spec)
            ReleaseLocks.sha256(json.encodeToString(projected).toByteArray())
        } }
    /** Fresh private Quadlet import from an independently authenticated Kopia
     * scratch extraction. Only resources and volumes are imported: no archived
     * initializer, direct-backend job ledger or application container is run.
     */
    fun importQuadletKopia(inventory: AcquiredInventory, source: String, sourceBundle: String,
        captureId: String, verificationId: String, target: String, controllerHash: String,
        installer: RuntimeQuadletInstaller = RuntimeQuadletInstaller()): GenerationOutcome = mutating {
        require(id.matches(target) && id.matches(source) && target != source &&
            controllerHash.matches(hash) &&
            captureId.matches(Regex("cap-[a-f0-9]{12}")) && verificationId.matches(Regex("ver-[a-f0-9]{12}")))
        val (original, originals) = load(source, sourceBundle)
        require(original.request.store == RuntimeStore.CANONICAL_V2 && original.ownership != null &&
            originals.size == 1 && originals.single().executionBackend == RuntimeExecutionBackend.QUADLET_V2)
        val snapshot = RecoveryReferenceOperations.receipt(base, source, sourceBundle, captureId)
        val sourceRoot = base.resolve(source)
        val terminal = requireNotNull(RuntimeQuadletCapacityTerminal.read(sourceRoot, original, sourceBundle))
        val verification = sourceRoot.resolve("kopia-verifications/$verificationId")
        directory(verification)
        val checked = GenerationRecovery.validateKopia(verification.resolve("recovered"), snapshot)
        require(checked.bundle == original && checked.check == json.decodeFromString<GenerationRecoveryCheck>(
            data(verification.resolve("verify.result.json")).decodeToString()) &&
            checked.manifest.quadletSources.singleOrNull()?.terminalSha256 ==
                ReleaseLocks.sha256(data(sourceRoot.resolve("quadlet-capacity.terminal.json"))) &&
            checked.manifest.quadletSources.single().member == originals.single().name &&
            !checked.check.runtimeImported && !checked.check.functionalRestoreVerified)
        PinnedBackupController.verifyDistribution(Path.of(
            "/mnt/media/p0-v3/runtime-supervision/releases/$controllerHash"), controllerHash, "p0-v3-platform")
        val bundle = projectQuadletKopiaImport(inventory, checked, snapshot, target, controllerHash)
        require(bundle.members.size == 1 && bundle.members.single().spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2 &&
            bundle.members.single().spec.processes.none { it.oneShot } && bundle.ownership == null)
        admit(bundle, workers = 0)
        val root = base.resolve(target)
        require(!Files.exists(root, NOFOLLOW_LINKS) && !Files.exists(runtimeBase.resolve(bundle.members.single().spec.name), NOFOLLOW_LINKS))
        val bundleBytes = json.encodeToString(bundle).toByteArray()
        val targetHash = ReleaseLocks.sha256(bundleBytes)
        RecoveryReferenceOperations.protect(base, snapshot, "import", target)
        Files.createDirectory(root, PosixFilePermissions.asFileAttribute(privateDir))
        FileChannel.open(base, READ).use { it.force(true) }
        save(root.resolve("bundle.json"), bundleBytes)
        save(root.resolve("import.intent.json"), json.encodeToString(mapOf(
            "action" to "quadlet-cold-import-v1", "source" to source, "sourceBundleSha256" to sourceBundle,
            "targetBundleSha256" to targetHash, "controllerSha256" to controllerHash,
            "captureId" to captureId, "verificationId" to verificationId,
            "snapshotId" to snapshot.snapshotId, "sourceTerminalSha256" to
                ReleaseLocks.sha256(data(sourceRoot.resolve("quadlet-capacity.terminal.json"))))))
        save(root.resolve("recovery.source.json"), json.encodeToString(snapshot))
        save(root.resolve("recovery.check.json"), json.encodeToString(checked.check))
        val pin = bundle.members.single()
        val spec = pin.spec
        try {
            // Preparation owns its namespace gate and member lock itself. It
            // expressly forbids nesting under withOrderedNativeLocks: first
            // prepare sealed recovered inputs, then hold source+target locks
            // throughout all native import and immutable-unit effects.
            RuntimePreparation.prepare(spec, runtimeBase) {
                pin.inputHashes.mapValues { (file, expected) ->
                    val bytes = data(verification.resolve("recovered/${originals.single().name}/inputs/$file"))
                    require(ReleaseLocks.sha256(bytes) == expected) { "Recovered protected input changed" }
                    bytes.decodeToString(throwOnInvalidSequence = true)
                }
            }
            PrivateDeployment.withOrderedNativeLocks(listOf(originals.single().name, spec.name), runtimeBase) {
                require(RuntimeQuadletColdCapture(sourceRoot, original, sourceBundle, runtimeBase)
                    .audit(originals.single(), false).maintenanceId == terminal.fenceId)
                RuntimeQuadletPreflight.verify(spec)
                require(load(target, targetHash).first == bundle)
                installer.install(root, target, targetHash, spec)
                RuntimeQuadletResources(root, runtimeBase).provision(spec, pin.runtimeFingerprint, pin.inputHashes)
                val memberRoot = runtimeBase.resolve(spec.name)
                val fence = RuntimeMaintenance.create(memberRoot, pin.runtimeFingerprint, "restore", null)
                save(root.resolve("quadlet-import-fence.result.json"), json.encodeToString(fence))
                val recovered = verification.resolve("recovered")
                val archives = spec.volumes.associate { volume -> volume.id to
                    recovered.resolve("${originals.single().name}/volumes/${volume.id}.tar") }
                val hashes = spec.volumes.associate { volume ->
                    val name = "${originals.single().name}/volumes/${volume.id}.tar"
                    volume.id to (checked.manifest.volumes.singleOrNull { it.name == name }?.sha256
                        ?: checked.manifest.files.single { it.name == name }.sha256)
                }
                val readback = root.resolve("native-volume-readback")
                Files.createDirectory(readback, PosixFilePermissions.asFileAttribute(privateDir))
                FileChannel.open(root, READ).use { it.force(true) }
                val volumes = RuntimeQuadletColdImport(root).importVolumes(spec, pin.runtimeFingerprint,
                    archives, hashes, readback)
                save(root.resolve("quadlet-import-member.result.json"), json.encodeToString(volumes))
                if (quadletKopiaImportCohort(original) == ColdRestoreCohort.WHOLE_RELEASE) {
                    // The exact principal V2 projection retains controller and managed plans.
                    // Volume import alone is not a whole-release restore. Reuse the authenticated
                    // cold importers; RSS is inert, and no managed lane is started here.
                    require(bundle.request.rssPlan == null && bundle.request.recoveredRssPlan == original.request.rssPlan)
                    RecoveryControllerPayloads.restore(checked, root)
                    GenerationManagedComponents.importRecovered(original, bundle, checked.manifest, recovered, root)
                }
                GenerationOutcome("restore-import", targetHash, true, fences = mapOf(spec.name to fence.id)).also {
                    save(root.resolve("import.result.json"), json.encodeToString(it))
                }
            }
        } catch (failure: Exception) {
            GenerationOutcome("restore-import", targetHash, false, failure.javaClass.name).also {
                save(root.resolve("import.result.json"), json.encodeToString(it))
            }
        }
    }
    private fun captureLocked(generation: String, expected: String, captureId: String, custody: Path,
        kopia: GenerationSnapshotStore, backupRuntime: GenerationBackend? = null,
        backupFences: Map<String, String>? = null,
        quadletSource: QuadletCapacityTerminalObservation? = null, portable: PortableCaptureInputs? = null): CapturedPayload {
        require(captureId.matches(Regex("cap-[a-f0-9]{12}"))) { "Invalid capture identity" }
        val (bundle, specs) = load(generation, expected)
        val generationRoot = base.resolve(generation)
        require((portable == null) == (bundle.request.portable == null) && (portable == null || quadletSource == null))
        if (portable != null) require(portable.selected === portableInstall && portable.requireQuiescent() == portable.terminal)
        if (bundle.request.rssPlan != null) {
            require((quadletSource != null || portable != null) && quadletPrincipalBaoPhase(bundle, bundle.members.single()) == FragmentPhase.INSTALL) {
                "Managed RSS capture requires controller payload custody and exclusion"
            }
            QualificationCanonicalTopology.require(bundle, principalHost = true)
            GenerationRssOperations(base, rssSchedule).requireNeverEnrolledCapture(generationRoot)
        }
        RssQualificationIntents.requireClear(generationRoot)
        if (portable == null) completedCaptureSource(bundle, expected, allowRecovered = backupRuntime != null)
        val runtime = backupRuntime ?: backend(bundle)
        val cold = runtime as? ColdGenerationBackend ?: error("Cold capture backend unavailable")
        val observations = specs.map { runtime.audit(it, false) }
        fun matches(fences: Map<String, String>) = fences.keys == specs.map { it.name }.toSet() && observations.all {
            it.maintenanceId != null && it.maintenanceId == fences[it.name]
        }
        val fences = if (backupRuntime == null) isolationOutcomes(generationRoot, expected).firstOrNull { it.passed && matches(it.fences) }?.fences
            ?: error("Capture requires verified generation isolation")
        else requireNotNull(backupFences).also { require(matches(it)) { "Backup fences changed before capture" } }
        val measured = portable?.capacity ?: capacity(bundle.request.store)
        RuntimeLockBudget.requireAvailable(measured.availableRuntimeLocks, workers = 3)
        require(measured.availableMemoryMiB >= 1024 + bundle.request.memoryHeadroomMiB) {
            "Insufficient capture headroom; protected data must not be evicted"
        }
        admitRecoveryScratch(bundle.request, measured, 4)
        val payloadBudget = Math.multiplyExact(bundle.request.recoveryStateReservationMiB ?: bundle.request.diskReservationMiB, 1048576L)
        fun ensure(path: Path) {
            require(path.parent.toRealPath() == path.parent &&
                (Files.getAttribute(path.parent, "unix:uid") as Number).toLong() == UnixSystem().uid &&
                Files.getPosixFilePermissions(path.parent).none { it.name in setOf("GROUP_WRITE", "OTHERS_WRITE") }) { "Unsafe capture parent" }
            if (!Files.exists(path, NOFOLLOW_LINKS)) {
                Files.createDirectory(path, PosixFilePermissions.asFileAttribute(privateDir))
                FileChannel.open(path.parent, READ).use { it.force(true) }
            }
            directory(path)
        }
        val captures = generationRoot.resolve("kopia-captures"); ensure(captures); ensure(custody)
        val repository = generationRoot.resolve("kopia-store")
        ensure(repository)
        val root = captures.resolve(captureId)
        Files.createDirectory(root, PosixFilePermissions.asFileAttribute(privateDir))
        FileChannel.open(captures, READ).use { it.force(true) }
        val payloads = linkedMapOf("source/bundle.json" to generationRoot.resolve("bundle.json"))
        specs.forEach { spec ->
            payloads["${spec.name}/spec.json"] = runtimeBase.resolve("${spec.name}.json")
            PrivateDeployment.inputNames(spec).forEach { input -> payloads["${spec.name}/inputs/$input"] = runtimeBase.resolve(spec.name).resolve(input) }
            if (Files.exists(runtimeBase.resolve(spec.name).resolve("runtime.jobs"), NOFOLLOW_LINKS)) {
                require(spec.executionBackend == RuntimeExecutionBackend.DIRECT_PODMAN_V1 && quadletSource == null) {
                    "Quadlet source cannot inherit direct-backend runtime.jobs"
                }
                payloads["${spec.name}/jobs.json"] = runtimeBase.resolve(spec.name).resolve("runtime.jobs")
            }
            spec.volumes.forEach { volume -> payloads["${spec.name}/volumes/${volume.id}.tar"] = root.resolve("${spec.name}-${volume.id}.tar") }
        }
        val portableEvidence = portable?.let {
            QuadletColdEvidence.portableCapture(it.selected.context,bundle,expected,it.terminal).also { evidence ->
                require(evidence.payloads.keys.none(payloads::containsKey))
                payloads.putAll(evidence.payloads)
            }.evidence
        }
        val quadletEvidence = portableEvidence ?: quadletSource?.let { original ->
            val member = specs.single()
            require(member.executionBackend == RuntimeExecutionBackend.QUADLET_V2 &&
                original.member == member.name && original.bundleSha256 == expected &&
                original.generation == generation &&
                RuntimeQuadletCapacityTerminal.read(generationRoot, bundle, expected) == original)
            val files = original.originalEvidenceSha256.keys.sorted()
            payloads[QuadletColdEvidence.terminal(member.name)] = generationRoot.resolve("quadlet-capacity.terminal.json")
            for (file in files) payloads[QuadletColdEvidence.original(member.name, file)] = generationRoot.resolve(file)
            QuadletColdSourceEvidence(member.name,
                ReleaseLocks.sha256(data(generationRoot.resolve("quadlet-capacity.terminal.json"))), files)
        }
        val volumeExports = payloads.values.filter { it.parent == root }.toList()
        val ciPayload = portable?.ciPayloads?.invoke(root.resolve("portable-ci-export")).orEmpty()
        val controllerFiles = RecoveryControllerPayloads.capture(generationRoot,payloads,ciPayload)
        require(bundle.request.rssPlan == null || "controller/rss/state/rss-state.json" in controllerFiles)
        val plannedManaged = if (bundle.request.managedLanes == null) emptySet() else setOf(
            "managed/index.json", "managed/oracle.json", "managed/source-manifest.toml",
            "managed/home/tree.tar", "managed/workspace/tree.tar", "managed/manifests/tree.tar", "managed/transcripts/tree.tar")
        val credentialHead = if (base == BASE && runtimeBase == PrivateDeployment.BASE &&
            bundle.request.store == RuntimeStore.CANONICAL_V2)
            NativeCredentialRevision.expectedCaptureHeadSha256(generationRoot) else null
        val plannedCredentials = if (base == BASE && runtimeBase == PrivateDeployment.BASE &&
            bundle.request.store == RuntimeStore.CANONICAL_V2)
            NativeCredentialRevision.expectedCapturePaths(generationRoot) else emptySet()
        require((credentialHead == null) == plannedCredentials.isEmpty() &&
            plannedCredentials.intersect(payloads.keys + plannedManaged).isEmpty())
        save(root.resolve("capture.intent.json"), json.encodeToString(GenerationCaptureIntent(captureId, generation, expected,
            fences, payloads.keys + plannedManaged + plannedCredentials, credentialHeadSha256 = credentialHead)))
        fun failed(error: Exception): Nothing {
            val interrupted = Thread.interrupted() || error is InterruptedException
            try { save(root.resolve("capture.result.json"),
                json.encodeToString(KopiaCaptureOutcome(captureId, expected, false, failureType = error.javaClass.name))) }
            finally { if (interrupted) Thread.currentThread().interrupt() }
            throw error
        }
        try {
            val frozen = mutableListOf<FrozenRuntimeObservation>()
            fun collect(index: Int): CapturedPayload {
                if (index < specs.size) return cold.withFrozen(specs[index], fences.getValue(specs[index].name)) { observed ->
                    require(observed.name == specs[index].name && observed.fingerprint == bundle.members[index].runtimeFingerprint &&
                        observed.fenceId == fences[observed.name]) { "Foreign frozen observation" }
                    frozen += observed
                    collect(index + 1)
                }
                // Every member lock remains held until all export/encryption/verification work returns.
                if (portable == null) completedCaptureSource(bundle, expected, allowRecovered = backupRuntime != null)
                else require(portable.requireQuiescent() == portable.terminal)
                var exported = payloads.values.filterNot { it in volumeExports }.fold(0L) { total, path ->
                    Math.addExact(total, Files.size(path))
                }
                if (base == BASE && runtimeBase == PrivateDeployment.BASE &&
                    bundle.request.store == RuntimeStore.CANONICAL_V2) {
                    require(exported <= payloadBudget)
                    val capturedCredentials = NativeCredentialRevision.captureEffective(generationRoot, root,
                        payloads, Math.subtractExact(payloadBudget, exported), credentialHead)
                    require(capturedCredentials.toSet() == plannedCredentials &&
                        capturedCredentials.size == plannedCredentials.size)
                    exported = payloads.values.filterNot { it in volumeExports }.fold(0L) { total, path ->
                        Math.addExact(total, Files.size(path))
                    }
                }
                for (spec in specs) for (volume in spec.volumes) {
                    require(exported < payloadBudget) { "Capture export budget exceeded" }
                    val target = payloads.getValue("${spec.name}/volumes/${volume.id}.tar")
                    cold.exportVolume(spec, volume, target, Math.subtractExact(payloadBudget, exported))
                    RecoveryCapsule.guard(target, RecoveryCapsule.MAX_TOTAL)
                    exported = Math.addExact(exported, Files.size(target))
                    require(exported <= payloadBudget) { "Capture aggregate budget exceeded" }
                }
                val managedBudget = Math.subtractExact(payloadBudget,exported)
                if (portable == null) GenerationManagedComponents.capture(generationRoot,root,captureId,payloads,managedBudget)
                else GenerationManagedComponents.capture(generationRoot,root,captureId,payloads,managedBudget) { path,plan ->
                    require(path == portable.selected.host.generationRoot)
                    ManagedLaneRuntime.portable(portable.selected.host,plan)
                }
                require(payloads.values.fold(0L) { total, path -> Math.addExact(total, Files.size(path)) } <= payloadBudget) {
                    "Capture payload exceeds admitted release reservation"
                }
                val segments = RecoverySegments.prepare(payloads)
                val described = RecoveryCapsule.describe(payloads)
                val manifest = CapsuleManifest(id = captureId, generation = generation, bundleSha256 = expected,
                    members = frozen.toList(), files = described, volumes = segments,
                    controllerFiles = controllerFiles, managedFiles = payloads.keys.filter { it.startsWith("managed/") }.sorted(),
                    quadletSources = listOfNotNull(quadletEvidence),
                    credentialFiles = described.filter { it.name.startsWith("credential-revisions/") })
                GenerationManagedComponents.validateCaptured(bundle, manifest, root)
                val result = CapturedPayload(kopia.snapshot(repository.resolve("repository"), custody.resolve("$generation.env"), root, manifest, payloads))
                load(generation, expected)
                return result
            }
            val verification = collect(0)
            val result = json.encodeToString(KopiaCaptureOutcome(captureId, expected, true, verification.kopia))
            // Remove only this attempt's scratch exports AFTER authenticated verification. Never source data or intents.
            (payloads.values.filter { it.parent == root } + volumeExports).distinct().forEach(Files::delete)
            if (portable != null) {
                val ciExport = root.resolve("portable-ci-export")
                val copied = ciPayload.values.filter { it.parent == ciExport }
                require(copied.size == PortableForgejoCi.RECOVERY_FILES.size &&
                    Files.list(ciExport).use { it.toList().toSet() } == copied.toSet())
                copied.forEach(Files::delete)
                Files.delete(ciExport)
                ReleasePrivateFiles.sync(root)
            }
            val credentialScratch = root.resolve("credential-capture")
            if (Files.exists(credentialScratch, NOFOLLOW_LINKS)) Files.walk(credentialScratch).use { entries ->
                entries.sorted(Comparator.reverseOrder()).forEach(Files::delete)
            }
            save(root.resolve("capture.result.json"), result)
            // Caller atomically replaces its pre-repository pending fence with this durable native receipt.
            return verification
        } catch (error: InterruptedException) { failed(error) }
        catch (error: Exception) { failed(error) }
    }
    fun verifyCapture(generation: String, expected: String, captureId: String,
        custody: Path = Path.of("/mnt/media/p0-v3/generation-custody")): CapsuleVerification = locked {
        require(id.matches(generation) && hash.matches(expected) && captureId.matches(Regex("cap-[a-f0-9]{12}"))) { "Invalid capture binding" }
        val root = base.resolve(generation).resolve("captures").resolve(captureId); directory(root)
        val result = json.decodeFromString<GenerationCaptureOutcome>(data(root.resolve("capture.result.json")).decodeToString())
        require(result.passed && result.id == captureId && result.bundleSha256 == expected) { "No completed capture" }
        val verified = RecoveryCapsule.verify(root.resolve("state.cap"), custody.resolve("$captureId.key"), captureId, generation, expected)
        require(verified == result.verification) { "Capture evidence changed" }
        verified
    }
    fun isolate(generation: String, expected: String): GenerationOutcome = mutating { isolateLocked(generation, expected) }
    /** Stops/fences only: no accepted application write or initializer can be retried here. */
    fun reconcileIsolation(generation: String, expected: String, reconciliationId: String, priorIntent: String): GenerationOutcome = mutating {
        isolateLocked(generation, expected, reconciliationId, priorIntent)
    }
}

package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

@Serializable internal data class ActivationInput(val path: String, val sha256: String)
@Serializable internal data class ActivationImagePin(val reference: String, val imageId: String)
/** Digest-bound closure, not an acquisition attestation. Runtime images and both running controllers are reobserved. */
@Serializable internal data class ActivationArtifactClosure(val schemaVersion: Int = 1, val controllers: Map<String, String>,
    val images: Map<String, ActivationImagePin>, val assets: Map<String, String>)
@Serializable internal data class ActivationEvidenceBinding(val inventory: ActivationInput, val manifest: ActivationInput,
    val candidate: ActivationInput, val artifacts: ActivationInput, val qualificationJournal: String, val qualificationHead: String,
    val acceptanceControllerSha256: String)
internal fun interface AcceptanceControllerProcess { fun run(argv: List<String>, directory: Path): RuntimeCommandResult }

/** No shell interpolation, inherited JVM injection, network calls or model requests. Only the pinned local verifier. */
internal class LocalAcceptanceControllerProcess(private val timeoutMillis: Long = 120_000) : AcceptanceControllerProcess {
    override fun run(argv: List<String>, directory: Path): RuntimeCommandResult {
        require(timeoutMillis in 1..120_000 && argv.isNotEmpty() && Path.of(argv.first()).isAbsolute)
        ReleasePrivateFiles.directory(directory)
        val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
        val output = Files.createTempFile(directory, "authority-", ".stdout", mode)
        val error = Files.createTempFile(directory, "authority-", ".stderr", mode)
        val builder = ProcessBuilder(argv).directory(directory.toFile()).redirectOutput(output.toFile()).redirectError(error.toFile())
        builder.environment().apply {
            clear(); put("JAVA_HOME", "/usr/lib/jvm/java-21-openjdk-amd64"); put("PATH", "/usr/bin:/bin")
            put("JAVA_OPTS", "-Xms32m -Xmx512m"); put("LANG", "C.UTF-8"); put("HOME", directory.toString())
        }
        val process = builder.start()
        try {
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
            while (!process.waitFor(50, TimeUnit.MILLISECONDS)) {
                check(System.nanoTime() < deadline && Files.size(output) <= 4 * 1024 * 1024 && Files.size(error) <= 4 * 1024 * 1024) {
                    "Acceptance authorization exceeded time/output bound; retain claim and diagnostics"
                }
            }
            require(Files.size(output) <= 4 * 1024 * 1024 && Files.size(error) <= 4 * 1024 * 1024)
            val bytes = if (Files.size(output) == 0L) byteArrayOf() else ReleasePrivateFiles.read(output)
            return RuntimeCommandResult(process.exitValue(), bytes.decodeToString(throwOnInvalidSequence = true))
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt(); throw interrupted
        } finally {
            val interrupted = Thread.interrupted()
            try {
                if (process.isAlive) {
                    process.descendants().use { descendants -> descendants.forEach { it.destroyForcibly() } }
                    process.destroyForcibly()
                    process.waitFor(5, TimeUnit.SECONDS)
                }
            } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
            finally { if (interrupted) Thread.currentThread().interrupt() }
            // Retain private diagnostics, including uncertainty; never print them to public/controller logs.
        }
    }
}

/** Concrete production authority. Acceptance revalidates and locks complete history through durable consumption.
 * Live facts are independently reobserved by the Platform adapter before both operations. No permissive fallback.
 */
internal class QualifiedActivationAuthorization(private val evidence: ActivationEvidenceBinding,
    private val transactionJournal: Path, private val consumptionRoot: Path,
    private val controllerRoot: Path, private val verifyController: () -> Unit,
    private val observeLive: (ReleaseDeploymentBinding, JsonObject) -> Unit,
    private val process: AcceptanceControllerProcess,
    private val activeSite: ActiveSiteRegistry? = null) : ReleaseActiveSiteAuthorization {
    companion object {
        private val json = Json { encodeDefaults = true; ignoreUnknownKeys = false }
        private val hash = Regex("[a-f0-9]{64}")
        private fun closure(pin: ActivationInput): ActivationArtifactClosure {
            val bytes = ReleasePrivateFiles.read(Path.of(pin.path))
            require(ReleaseLocks.sha256(bytes) == pin.sha256)
            return json.decodeFromString<ActivationArtifactClosure>(bytes.decodeToString()).also {
                require(it.schemaVersion == 1 && it.controllers.keys == setOf("platform", "acceptance") &&
                    it.controllers.values.all(hash::matches) && it.images.size in 1..256 && it.assets.size <= 1024 &&
                    (it.images.keys + it.assets.keys).all { name -> name.matches(Regex("[a-z][a-z0-9-]{0,95}")) } &&
                    it.assets.values.all(hash::matches) && it.images.entries.all { (product,image) ->
                        hash.matches(image.imageId) &&
                            (image.reference.matches(Regex("[a-z0-9][a-z0-9./_:-]*@sha256:[a-f0-9]{64}")) ||
                                product=="qualification-client" && image.reference=="sha256:${image.imageId}")
                    }) { "Incomplete or malformed activation artifact closure" }
                if(it.images["qualification-client"]?.reference?.startsWith("sha256:")==true)
                    qualifiedLocalClient(it)
            }
        }
        /** A local config ID is not a RepoDigest. Admit it only for the ACTUAL
         * qualified-client build whose signed original envelope, final inventory,
         * OCI manifest and config are all bound to this frozen closure. */
        private fun qualifiedLocalClient(closure: ActivationArtifactClosure): AcquiredImage {
            val pin=requireNotNull(closure.images["qualification-client"])
            require(pin.reference=="sha256:${pin.imageId}" && hash.matches(pin.imageId))
            fun rootFile(path:Path,limit:Int,sha:String):ByteArray {
                require(path.isAbsolute && path.normalize()==path && path.toRealPath()==path &&
                    Files.isRegularFile(path,NOFOLLOW_LINKS) && Files.size(path) in 1..limit &&
                    (Files.getAttribute(path,"unix:uid",NOFOLLOW_LINKS) as Number).toLong()==0L &&
                    (Files.getAttribute(path,"unix:nlink",NOFOLLOW_LINKS) as Number).toLong()==1L &&
                    Files.getPosixFilePermissions(path,NOFOLLOW_LINKS)==
                        PosixFilePermissions.fromString("rw-r--r--"))
                return Files.readAllBytes(path).also { require(ReleaseLocks.sha256(it)==sha) }
            }
            val platform=requireNotNull(closure.controllers["platform"])
            val envelope=rootFile(Path.of("/mnt/media/p0-v3/runtime-supervision/releases/$platform/lib/qualification-inputs-v2.json"),
                4*1024*1024,requireNotNull(closure.assets["qualification-inputs-v2"]))
            val key=rootFile(Path.of("/mnt/media/p0-v3/release-trust/qualification-producer-ed25519.pub"),
                4096,requireNotNull(closure.assets["qualification-producer-key"]))
            val (body,_)=QualificationPrerequisites.verifySigned(envelope,key)
            val image=body.qualificationClient.images.single()
            val buildPin=requireNotNull(body.officialImageBuildResult)
            val acquisitionPin=requireNotNull(body.officialAcquisitionResult)
            require(buildPin.sha256==closure.assets["qualification-official-final-build-result"] &&
                acquisitionPin.sha256==closure.assets["qualification-official-acquisition-result"] &&
                image.product=="qualification-client" && image.source=="FIRST_PARTY_LOCAL_QCLIENT_IMAGE" &&
                image.pinnedImage==pin.reference && image.imageId==pin.imageId &&
                image.repoDigests.isEmpty() && image.architecture=="amd64" && image.os=="linux")
            val resultPath=Path.of(buildPin.path)
            val operation=resultPath.parent
            require(operation.parent==GenerationRuntime.BASE.resolve("qualification-client-builds") &&
                operation.fileName.toString().matches(Regex("qcb-[a-f0-9]{12}")) &&
                resultPath==operation.resolve("verification.result.json"))
            val resultBytes=ReleasePrivateFiles.read(resultPath,65536)
            require(ReleaseLocks.sha256(resultBytes)==buildPin.sha256)
            val result=json.decodeFromString<QualificationClientBuildResult>(
                resultBytes.decodeToString(throwOnInvalidSequence=true))
            require(result.phase=="IMAGE" && result.buildId==operation.fileName.toString() &&
                result.imageId==image.imageId && result.manifestDigest==image.selectedManifestDigest &&
                result.localImage==image.pinnedImage && result.tag==image.reference &&
                (result.pinnedImage==null || result.pinnedImage==
                    "localhost/p0v3-qualified-client@${result.manifestDigest}"))
            val inventory=ReleasePrivateFiles.read(operation.resolve("final-inventory.json"),65536)
            require(inventory.contentEquals(json.encodeToString(body.qualificationClient).encodeToByteArray()))
            ImageStaging.verifiedLocalQualificationImage(image)
            return image
        }
        fun real(evidence: ActivationEvidenceBinding, transactionJournal: Path, consumptionRoot: Path,
            caddy: TransactionalCaddy, activeSite: ActiveSiteRegistry? = null): QualifiedActivationAuthorization {
            require(hash.matches(evidence.acceptanceControllerSha256) &&
                consumptionRoot == Path.of("/mnt/media/p0-v3/release-activation-consumptions")) { "Canonical activation consumption namespace required" }
            val controller = Path.of("/mnt/media/p0-v3/runtime-supervision/acceptance-releases/${evidence.acceptanceControllerSha256}")
            return QualifiedActivationAuthorization(evidence, transactionJournal, consumptionRoot, controller,
                {
                    PinnedBackupController.verify(closure(evidence.artifacts).controllers.getValue("platform"))
                    PinnedBackupController.verifyDistribution(controller, evidence.acceptanceControllerSha256, "p0-v3-acceptance")
                },
                { deployment, candidate ->
                    val selected=closure(evidence.artifacts)
                    val local=selected.images["qualification-client"]?.takeIf {
                        it.reference=="sha256:${it.imageId}" }?.let { qualifiedLocalClient(selected) }
                    if(local!=null) {
                        val readback=PrivateRootfulCommands(35,RuntimeStore.CANONICAL_V2)
                            .run(listOf("image","inspect",local.pinnedImage))
                        require(readback.exitCode==0)
                        ImageStaging.localNativeIdentity(local,readback.output)
                    }
                    val images = selected.images.values.map { it.reference to it.imageId }.toSet()
                    val upstreams = GenerationRuntime.real().checkActivationSource(deployment, candidate, images)
                    require(caddy.observeRestrictedSlotSha256(deployment.generationId, upstreams) == deployment.restrictedConfigurationSha256) { "Restricted Caddy binding changed before activation" }
                }, LocalAcceptanceControllerProcess(), activeSite)
        }
    }
    private fun candidate(): JsonObject {
        for (pin in listOf(evidence.inventory, evidence.manifest, evidence.candidate, evidence.artifacts)) {
            require(hash.matches(pin.sha256) && ReleaseLocks.sha256(ReleasePrivateFiles.read(Path.of(pin.path))) == pin.sha256) { "Activation definition input changed" }
        }
        require(hash.matches(evidence.qualificationHead) && hash.matches(evidence.acceptanceControllerSha256))
        val raw=ReleasePrivateFiles.read(Path.of(evidence.candidate.path))
        return json.parseToJsonElement(raw.decodeToString(throwOnInvalidSequence=true)).jsonObject.also {
            require(raw.contentEquals(GenerationRuntime.canonicalLocalCandidate(it)) &&
                it.getValue("artifactsSha256") == JsonPrimitive(evidence.artifacts.sha256) &&
                closure(evidence.artifacts).controllers.getValue("acceptance") == evidence.acceptanceControllerSha256) {
                "Nine-field canonical candidate or verifier/artifact closure is not frozen"
            }
        }
    }
    private fun bindingJson(binding: ReleaseActivationBinding) = buildJsonObject {
        put("transactionId", binding.transactionId); put("lockDigest", binding.lockDigest); put("acceptedJournalHead", binding.acceptedJournalHead)
        put("deployment", json.encodeToJsonElement(binding.deployment))
    }
    private fun admission(binding: ReleaseActivationBinding, claim: String? = null) {
        binding.deployment.validate(); ReleasePrivateFiles.directory(consumptionRoot)
        require(!Files.exists(consumptionRoot.resolve("${binding.deployment.generationId}.consumed.json"), NOFOLLOW_LINKS)) { "Generation activation already consumed or uncertain" }
        val records = TransactionJournal.verify(transactionJournal)
        val last = records.last()
        require(last.transactionId == binding.transactionId && last.lockDigest == binding.lockDigest && last.deployment == binding.deployment &&
            if (claim == null) last.phase == Phase.ACCEPTED && last.hash == binding.acceptedJournalHead
            else last.phase == Phase.ACTIVATION_STARTED && last.hash == claim && last.prevHash == binding.acceptedJournalHead) { "Activation journal binding changed" }
        val candidate = candidate()
        require(candidate.getValue("sitePolicySha256").jsonPrimitive.content == binding.deployment.sitePolicySha256)
        verifyController()
        observeLive(binding.deployment, candidate)
    }
    private fun call(operation: String, binding: ReleaseActivationBinding, extra: List<String> = emptyList()): JsonObject {
        val args = listOf(controllerRoot.resolve("bin/p0-v3-acceptance").toString(), operation,
            evidence.inventory.path, evidence.manifest.path, evidence.candidate.path, evidence.qualificationJournal,
            evidence.qualificationHead, bindingJson(binding).toString()) + extra
        val result = process.run(args, consumptionRoot)
        check(result.exitCode == 0 && result.output.toByteArray().size in 1..4 * 1024 * 1024) { "Pinned acceptance authorization refused; no activation effects authorized" }
        return json.parseToJsonElement(result.output).jsonObject
    }
    private fun verifyPermit(permit: JsonObject, binding: ReleaseActivationBinding): String {
        require(permit.keys == setOf("schemaVersion", "binding", "candidate", "qualificationHead", "secondTrialId", "snapshotId", "evaluationHashes") &&
            permit.getValue("schemaVersion") == JsonPrimitive(1) && permit.getValue("binding") == bindingJson(binding) &&
            permit.getValue("candidate") == candidate() && permit.getValue("qualificationHead") == JsonPrimitive(evidence.qualificationHead)) { "Foreign activation permit" }
        val snapshot = permit.getValue("snapshotId").jsonPrimitive.content
        val transaction = TransactionJournal.verify(transactionJournal).last()
        require(transaction.update == null || transaction.qualificationSnapshotId != null)
        require(snapshot.matches(Regex("cap-[a-f0-9]{12}")) &&
            (transaction.qualificationSnapshotId ?: transaction.snapshotId) == snapshot) {
            "Transaction snapshot differs from the qualified functional restore"
        }
        val selected = permit.getValue("secondTrialId").jsonPrimitive.content
        val evaluations = permit.getValue("evaluationHashes").jsonObject
        require(selected.matches(Regex("[a-z][a-z0-9-]{0,95}")) && selected in evaluations && evaluations.size in 2..10000 &&
            evaluations.values.all { it.jsonPrimitive.isString && hash.matches(it.jsonPrimitive.content) })
        // Preserve the typed Acceptance serialization order; the protocol response is checked against its digest at consume.
        return ReleaseLocks.sha256(permit.toString().toByteArray())
    }
    override fun verify(binding: ReleaseActivationBinding): String {
        admission(binding)
        if (TransactionJournal.verify(transactionJournal).last().update != null)
            requireNotNull(activeSite) { "Owned activation requires global active-site authority" }.admitOriginal(binding.deployment)
        else activeSite?.admitFresh(binding.deployment)
        // The pure permit verifier remains usable without a registry for historical source
        // fixtures; ReleaseTransaction.activate always requires the typed site selector and
        // production ReleaseDispatch always supplies realFresh or an original site actor.
        return verifyPermit(call("activation-verify", binding), binding)
    }
    override fun consume(binding: ReleaseActivationBinding, permitSha256: String, activationJournalHead: String) {
        require(hash.matches(permitSha256) && hash.matches(activationJournalHead))
        admission(binding, activationJournalHead)
        require(TransactionJournal.verify(transactionJournal).last().activationPermitSha256 == permitSha256)
        // Reverification is not replaced by trusting a prior permit file or signature.
        require(verifyPermit(call("activation-verify", binding), binding) == permitSha256) { "Qualification evidence changed before consumption" }
        val claim = ReleasePrivateFiles.read(transactionJournal, 1048576)
        val receipt = call("activation-consume", binding, listOf(permitSha256, transactionJournal.toString(), ReleaseLocks.sha256(claim), consumptionRoot.toString()))
        val expected = buildJsonObject {
            put("schemaVersion", 1); put("generation", binding.deployment.generationId); put("permitSha256", permitSha256)
            put("activationJournalHead", activationJournalHead); put("qualificationHead", evidence.qualificationHead); put("claimJournalSha256", ReleaseLocks.sha256(claim))
        }
        require(receipt == expected) { "Foreign activation consumption acknowledgement" }
        val retained = json.parseToJsonElement(ReleasePrivateFiles.read(consumptionRoot.resolve("${binding.deployment.generationId}.consumed.json")).decodeToString()).jsonObject
        require(retained.getValue("consumption") == expected && retained.getValue("claimJournal") == JsonPrimitive(claim.decodeToString()) &&
            verifyPermit(retained.getValue("permit").jsonObject, binding) == permitSha256) { "Activation consumption was not durably retained" }
    }
    override fun select(binding: ReleaseActivationBinding, permitSha256: String,
        activationJournalHead: String, qualificationSnapshotId: String): String =
        requireNotNull(activeSite) { "Original site registry not independently bootstrapped" }
            .select(binding, permitSha256, activationJournalHead, qualificationSnapshotId)
    override fun finalize(binding: ReleaseActivationBinding, committed: JournalRecord, selectionSha256: String) =
        requireNotNull(activeSite) { "Owned active site selection is missing" }
            .finalize(binding, committed, selectionSha256)
}

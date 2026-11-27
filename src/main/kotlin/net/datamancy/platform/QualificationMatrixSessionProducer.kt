package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** Owner-only projection of the Social factory's authentic original principal.
 * The old Android QClient action/receipt remains unchanged; a caller-supplied
 * untyped source path cannot supply original or imported refresh authority. */
internal object QualificationMatrixSessionProducer {
    private val json = Json { ignoreUnknownKeys = false; encodeDefaults = true }
    private val hash = Regex("[a-f0-9]{64}")
    private const val registered = "01J00000000000000000000001"
    private fun read(path: Path, maximum: Int = 65536) = ReleasePrivateFiles.read(path, maximum)
    private fun obj(path: Path) = json.parseToJsonElement(read(path)
        .decodeToString(throwOnInvalidSequence = true)).jsonObject
    private fun save(path: Path, value: JsonObject) {
        require(!Files.exists(path, NOFOLLOW_LINKS))
        ReleasePrivateFiles.save(path, json.encodeToString(value).encodeToByteArray())
    }
    /** Transitional overload retained for C1 source compatibility, never for authority.
     * Recovery must pass its independently authenticated typed original/import. */
    fun produce(caseDir: Path, currentNativeDir: Path, sourceNativeDir: Path,
        context: JsonObject, originalOracle: JsonObject,
        phase: String, generation: String, androidInvocationId: String,
        pin: GenerationPin, sourcePin: GenerationPin, roots: ActivationInput,
        bundle: GenerationBundle, bundleSha: String): Map<String, JsonElement> =
        error("Typed original Matrix custody required; no source-host restore fallback")

    fun produce(caseDir: Path, currentNativeDir: Path, originalOracle: JsonObject,
        verified: VerifiedMatrixOriginal, phase: String, generation: String,
        androidInvocationId: String, pin: GenerationPin, roots: ActivationInput,
        bundle: GenerationBundle, bundleSha: String, context: JsonObject): Map<String, JsonElement> {
        val owner = verified.owner; val reader = verified.reader
        GenerationRuntime.requireHeldMatrixIssuerLease(generation,bundleSha,phase,
            if (phase == "RESTORE") owner.sourceGenerationId else null)
        require(phase in setOf("INSTALL", "RESTORE") && bundle.request.id == generation &&
            pin.spec.name == "$generation-v2" && owner.generationId == generation &&
            reader.generationId == generation &&
            owner.principal == MatrixOriginalPrincipal.ORIGINAL_OWNER &&
            reader.principal == MatrixOriginalPrincipal.ORIGINAL_READER &&
            owner.sourceGenerationId == reader.sourceGenerationId &&
            owner.sourceElementInvocationId == reader.sourceElementInvocationId &&
            owner.releaseCandidateSha256 == reader.releaseCandidateSha256 &&
            owner.sourceBundleSha256 == reader.sourceBundleSha256 &&
            owner.roomId == reader.roomId &&
            owner.originalAccess.sha256 != reader.originalAccess.sha256 &&
            owner.originalRefresh.sha256 != reader.originalRefresh.sha256 &&
            originalOracle.getValue("sourceGenerationId").jsonPrimitive.content == owner.sourceGenerationId &&
            originalOracle.getValue("sourceRecipeSha256").jsonPrimitive.content == owner.selectedManifestSha256 &&
            originalOracle.getValue("matrixUserId").jsonPrimitive.content == owner.matrixUserId &&
            originalOracle.getValue("roomId").jsonPrimitive.content == owner.roomId &&
            originalOracle.getValue("mediaKeySha256").jsonPrimitive.content == verified.mediaKey.sha256 &&
            caseDir.parent == currentNativeDir.parent && caseDir != currentNativeDir)
        val intent = obj(currentNativeDir.resolve("intent.json"))
        val result = obj(currentNativeDir.resolve("result.json"))
        require(intent.getValue("serviceId") == JsonPrimitive("element") &&
            intent.getValue("surface") == JsonPrimitive("HEADLESS") &&
            intent.getValue("variant") == JsonPrimitive("NATIVE") &&
            intent.getValue("binding").jsonObject.getValue("phase") == JsonPrimitive(phase) &&
            intent.getValue("binding").jsonObject.getValue("generationId") == JsonPrimitive(generation) &&
            result.getValue("invocation") == intent && result.getValue("passed").jsonPrimitive.boolean &&
            result.getValue("finished").jsonPrimitive.boolean && result.getValue("exitCode").jsonPrimitive.int == 0)
        val head = QualificationMatrixSessionRefresh.currentHead(owner)
        val issued = QualificationMatrixSessionRefresh.issueAndroid(owner,
            MatrixSessionUse.AndroidStep(androidInvocationId,1),head,roots,bundle,pin,bundleSha)
        require(issued.sequence == 1)
        val token = caseDir.resolve("owner-proofs/matrix-original-owner-session.token")
        val receipt = caseDir.resolve("owner-proofs/matrix-original-owner-session.json")
        require(!Files.exists(token, NOFOLLOW_LINKS) && !Files.exists(receipt, NOFOLLOW_LINKS))
        ReleasePrivateFiles.save(token,issued.access)
        val tokenSha = ReleaseLocks.sha256(issued.access)
        val projection = buildJsonObject {
            put("schemaVersion",1); put("phase",phase)
            put("sourceGenerationId",owner.sourceGenerationId)
            put("targetGenerationId",generation); put("selectedManifestSha256",pin.manifestSha256)
            put("sourceRecipeSha256",owner.selectedManifestSha256)
            put("ownerUserId",owner.matrixUserId); put("ownerMasSubject",owner.masSubject)
            put("registeredClientId",registered); put("privateTokenSha256",tokenSha)
            put("pkceIssuanceSha256",owner.originalAccess.sha256)
            put("elementNativeInvocationId",intent.getValue("invocationId"))
            put("elementNativeResultSha256",ReleaseLocks.sha256(read(currentNativeDir.resolve("result.json"),1048576)))
        }
        val verify = JsonObject(context + ("freshOriginalSessionFile" to JsonPrimitive(token.toString())))
        require(QualificationMatrixDeviceActor.verifyOwnerToken(verify,roots,bundle,
            GenerationRuntime.BASE.resolve(generation),pin,bundleSha,issued.access) >= 1)
        save(receipt,projection)
        return mapOf("freshOriginalSessionFile" to JsonPrimitive(token.toString()),
            "freshOriginalSessionReceiptFile" to JsonPrimitive(receipt.toString()))
    }
    /** Internal owner action takes the factory handle; no JSON role or path can select it. */
    fun current(caseDir: Path, context: JsonObject, source: MatrixOriginalSession): JsonObject {
        val initial = obj(caseDir.resolve("owner-proofs/matrix-original-owner-session.json"))
        require(source.principal == MatrixOriginalPrincipal.ORIGINAL_OWNER &&
            context.getValue("freshOriginalSessionReceiptFile").jsonPrimitive.content ==
                caseDir.resolve("owner-proofs/matrix-original-owner-session.json").toString() &&
            initial.getValue("sourceGenerationId") == JsonPrimitive(source.sourceGenerationId) &&
            initial.getValue("targetGenerationId") == JsonPrimitive(source.generationId) &&
            initial.getValue("pkceIssuanceSha256") == JsonPrimitive(source.originalAccess.sha256))
        val count = (2..4).takeWhile { n -> Files.exists(caseDir.resolve(
            "owner-proofs/matrix-original-owner-session-$n.json"),NOFOLLOW_LINKS) }.size
        require((count+2..4).none { n -> Files.exists(caseDir.resolve(
            "owner-proofs/matrix-original-owner-session-$n.json"),NOFOLLOW_LINKS) ||
            Files.exists(caseDir.resolve("owner-proofs/matrix-original-owner-session-$n.token"),NOFOLLOW_LINKS) })
        val step = count + 1
        val token = caseDir.resolve("owner-proofs/matrix-original-owner-session" +
            (if (step == 1) "" else "-$step") + ".token")
        val receipt = caseDir.resolve("owner-proofs/matrix-original-owner-session" +
            (if (step == 1) "" else "-$step") + ".json")
        val value = obj(receipt)
        val sha = ReleaseLocks.sha256(read(token,8192))
        require(value.keys == initial.keys && value.filterKeys { it != "privateTokenSha256" } ==
            initial.filterKeys { it != "privateTokenSha256" } &&
            value.getValue("privateTokenSha256") == JsonPrimitive(sha))
        val caseId = obj(caseDir.resolve("intent.json")).getValue("invocationId").jsonPrimitive.content
        QualificationMatrixSessionRefresh.confirmAndroid(source,MatrixSessionUse.AndroidStep(caseId,step),sha)
        return if (step == 1) context else JsonObject(context + mapOf(
            "freshOriginalSessionFile" to JsonPrimitive(token.toString()),
            "freshOriginalSessionReceiptFile" to JsonPrimitive(receipt.toString())))
    }
    fun current(caseDir: Path, context: JsonObject): JsonObject =
        error("Typed original Matrix custody required for Android current session")

    /** Same external QClient prior-receipt input, independently bound owner-only handle. */
    fun renew(caseDir: Path, context: JsonObject, priorSha256: String,
        generation: String, invocation: String, phase: String, pin: GenerationPin,
        roots: ActivationInput, bundle: GenerationBundle, bundleSha: String,
        source: MatrixOriginalSession): JsonObject {
        GenerationRuntime.requireHeldMatrixIssuerLease(generation,bundleSha,phase,
            if (phase == "RESTORE") source.sourceGenerationId else null)
        require(priorSha256.matches(hash) && phase in setOf("INSTALL","RESTORE") &&
            source.principal == MatrixOriginalPrincipal.ORIGINAL_OWNER &&
            source.generationId == generation && pin.spec.name == "$generation-v2" &&
            caseDir == Path.of(context.getValue("freshOriginalSessionFile").jsonPrimitive.content).parent.parent &&
            obj(caseDir.resolve("intent.json")).getValue("invocationId") == JsonPrimitive(invocation))
        val first = caseDir.resolve("owner-proofs/matrix-original-owner-session.json")
        val initial = obj(first)
        require(initial.getValue("sourceGenerationId") == JsonPrimitive(source.sourceGenerationId) &&
            initial.getValue("pkceIssuanceSha256") == JsonPrimitive(source.originalAccess.sha256) &&
            initial.getValue("targetGenerationId") == JsonPrimitive(generation) &&
            initial.getValue("phase") == JsonPrimitive(phase))
        val count = (2..4).takeWhile { n -> Files.exists(caseDir.resolve(
            "owner-proofs/matrix-original-owner-session-$n.json"),NOFOLLOW_LINKS) }.size
        val step = count + 2
        require(step in 2..4 && (step..4).none { n -> Files.exists(caseDir.resolve(
            "owner-proofs/matrix-original-owner-session-$n.json"),NOFOLLOW_LINKS) ||
            Files.exists(caseDir.resolve("owner-proofs/matrix-original-owner-session-$n.token"),NOFOLLOW_LINKS) })
        val previous = if (step == 2) first else caseDir.resolve(
            "owner-proofs/matrix-original-owner-session-${step-1}.json")
        val prior = read(previous)
        val previousReceipt = obj(previous)
        val previousToken = caseDir.resolve("owner-proofs/matrix-original-owner-session" +
            (if (step == 2) "" else "-${step-1}") + ".token")
        val previousSha = ReleaseLocks.sha256(read(previousToken,8192))
        require(ReleaseLocks.sha256(prior) == priorSha256 && previousReceipt.keys == initial.keys &&
            previousReceipt.filterKeys { it != "privateTokenSha256" } ==
                initial.filterKeys { it != "privateTokenSha256" } &&
            previousReceipt.getValue("privateTokenSha256") == JsonPrimitive(previousSha))
        QualificationMatrixSessionRefresh.confirmAndroid(source,
            MatrixSessionUse.AndroidStep(invocation,step-1),previousSha)
        val head = QualificationMatrixSessionRefresh.currentHead(source)
        val issued = QualificationMatrixSessionRefresh.issueAndroid(source,
            MatrixSessionUse.AndroidStep(invocation,step),head,roots,bundle,pin,bundleSha)
        require(issued.sequence == step && ReleaseLocks.sha256(issued.access) != previousSha)
        val token = caseDir.resolve("owner-proofs/matrix-original-owner-session-$step.token")
        val receipt = caseDir.resolve("owner-proofs/matrix-original-owner-session-$step.json")
        ReleasePrivateFiles.save(token,issued.access)
        val next = JsonObject(initial + ("privateTokenSha256" to JsonPrimitive(
            ReleaseLocks.sha256(issued.access))))
        val verify = JsonObject(context + ("freshOriginalSessionFile" to JsonPrimitive(token.toString())))
        require(QualificationMatrixDeviceActor.verifyOwnerToken(verify,roots,bundle,
            GenerationRuntime.BASE.resolve(generation),pin,bundleSha,issued.access) >= 1)
        save(receipt,next)
        return buildJsonObject {
            put("sequence",step); put("priorSessionReceiptSha256",priorSha256)
            put("sessionReceiptSha256",ReleaseLocks.sha256(read(receipt)))
            put("sessionTokenSha256",ReleaseLocks.sha256(issued.access))
        }
    }
    fun renew(caseDir: Path, context: JsonObject, priorSha256: String,
        generation: String, invocation: String, phase: String, pin: GenerationPin,
        roots: ActivationInput, bundle: GenerationBundle, bundleSha: String): JsonObject =
        error("Typed original Matrix custody required for Android renewal")

    fun produceLiveKit(caseDir: Path, owner: MatrixOriginalSession, reader: MatrixOriginalSession,
        caseInvocationId: String, phase: String, pin: GenerationPin, roots: ActivationInput,
        bundle: GenerationBundle, bundleSha: String): Map<String, JsonElement> {
        GenerationRuntime.requireHeldMatrixIssuerLease(bundle.request.id,bundleSha,phase,
            if (phase == "RESTORE") owner.sourceGenerationId else null)
        require(owner.principal == MatrixOriginalPrincipal.ORIGINAL_OWNER &&
            reader.principal == MatrixOriginalPrincipal.ORIGINAL_READER &&
            owner.generationId == reader.generationId && owner.generationId == bundle.request.id &&
            owner.roomId == reader.roomId && owner.sourceBundleSha256 == reader.sourceBundleSha256 &&
            owner.releaseCandidateSha256 == reader.releaseCandidateSha256 &&
            owner.originalAccess.sha256 != reader.originalAccess.sha256 &&
            owner.originalRefresh.sha256 != reader.originalRefresh.sha256 &&
            caseDir.fileName.toString().startsWith("livekit--workflow--"))
        val actor = MatrixSessionUse.LiveKitCase(caseInvocationId)
        val originalContext = buildJsonObject { put("originalMatrixOracleFile", GenerationRuntime.BASE
            .resolve(bundle.request.id).resolve("matrix/original-case/original-oracle.json").toString()) }
        val ownerToken = QualificationMatrixSessionRefresh.issueLiveKit(owner,actor,
            QualificationMatrixSessionRefresh.currentHead(owner),roots,bundle,pin,bundleSha).access
        require(QualificationMatrixDeviceActor.verifyOriginalPrincipalToken(originalContext,roots,bundle,
            GenerationRuntime.BASE.resolve(bundle.request.id),pin,bundleSha,owner,ownerToken) >= 1)
        val readerToken = QualificationMatrixSessionRefresh.issueLiveKit(reader,actor,
            QualificationMatrixSessionRefresh.currentHead(reader),roots,bundle,pin,bundleSha).access
        require(!ownerToken.contentEquals(readerToken) &&
            QualificationMatrixDeviceActor.verifyOriginalPrincipalToken(originalContext,roots,bundle,
                GenerationRuntime.BASE.resolve(bundle.request.id),pin,bundleSha,reader,readerToken) >= 1)
        val ownerFile = caseDir.resolve("owner-proofs/livekit-original-owner.token")
        val readerFile = caseDir.resolve("owner-proofs/livekit-original-reader.token")
        ReleasePrivateFiles.save(ownerFile,ownerToken)
        ReleasePrivateFiles.save(readerFile,readerToken)
        return mapOf("ownerMatrixBearerFile" to JsonPrimitive(ownerFile.toString()),
            "readerMatrixBearerFile" to JsonPrimitive(readerFile.toString()))
    }
}

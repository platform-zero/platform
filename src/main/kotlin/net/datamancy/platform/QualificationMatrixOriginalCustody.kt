package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.*

/** Shared with the principal-specific journal. No caller-provided role or bearer is authority. */
internal enum class MatrixOriginalPrincipal { ORIGINAL_OWNER, ORIGINAL_READER }
internal sealed interface MatrixSessionUse {
    data class AndroidStep(val caseInvocationId: String, val groupStep: Int) : MatrixSessionUse
    data class LiveKitCase(val caseInvocationId: String) : MatrixSessionUse
}
internal enum class MatrixHeadState { VERIFIED_NO_ROTATIONS, ACKNOWLEDGED_ENTRY }
internal data class MatrixAcknowledgedHead(
    val principal: MatrixOriginalPrincipal,
    val sourceElementInvocationId: String,
    val sourceGenerationId: String,
    val generationId: String,
    val sourceBundleSha256: String,
    val selectedManifestSha256: String,
    val releaseCandidateSha256: String,
    val controllerDistributionSha256: String,
    val state: MatrixHeadState,
    val globalSequence: Int,
    val androidCompletedGroups: Int,
    val androidActiveStep: Int,
    val lastActor: MatrixSessionUse?,
    val originalAccessSha256: String,
    val latestAccessSha256: String,
    val latestRefreshSha256: String,
    val lastResultSha256: String?
)
internal data class MatrixOriginalSession(
    val principal: MatrixOriginalPrincipal,
    val sourceElementInvocationId: String,
    val sourceGenerationId: String,
    val generationId: String,
    val sourceBundleSha256: String,
    val selectedManifestSha256: String,
    val releaseCandidateSha256: String,
    val controllerDistributionSha256: String,
    val roomId: String,
    val matrixUserId: String,
    val masSubject: String,
    val upstreamSubject: String,
    val deviceId: String,
    val originalIntentSha256: String,
    val originalReceiptSha256: String,
    val originalAccess: ActivationInput,
    val originalRefresh: ActivationInput,
    val head: MatrixAcknowledgedHead
)
/** Owner-only handles: neither the media key nor either bearer is part of a case JSON. */
internal data class VerifiedMatrixOriginal(
    val owner: MatrixOriginalSession, val reader: MatrixOriginalSession, val mediaKey: ActivationInput
)

/** Fixed original custody. Every generation/case input is checked against sealed bytes;
 * importing an old receipt never grants permission to follow its historical path. */
internal object QualificationMatrixOriginalCustody {
    private val json = Json { ignoreUnknownKeys = false; encodeDefaults = true }
    private val sha = Regex("[a-f0-9]{64}")
    private val caseId = Regex("case-[a-f0-9-]{36}")
    private val room = Regex("![A-Za-z0-9_-]{8,80}:matrix\\.datamancy\\.net")
    private val subject = Regex("[a-f0-9-]{36}")
    private val device = Regex("[A-Za-z0-9_-]{8,80}")
    private val token = Regex("[A-Za-z0-9._~+/=-]{40,8192}")
    private const val client = "01J00000000000000000000001"
    private const val issuer = "https://matrix-auth.datamancy.net/"
    private val mode = PosixFilePermissions.fromString("rwx------")
    private fun obj(bytes: ByteArray): JsonObject = json.parseToJsonElement(
        bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
    private fun bytes(path: Path, maximum: Int = 8192) = ReleasePrivateFiles.read(path, maximum)
    private fun file(path: Path, maximum: Int = 8192) = obj(bytes(path, maximum))
    private fun text(o: JsonObject, key: String): String = o.getValue(key).jsonPrimitive.content
    private fun digest(path: Path, maximum: Int = 8192) = ReleaseLocks.sha256(bytes(path, maximum))
    private fun input(path: Path, maximum: Int = 8192) = ActivationInput(path.toString(), digest(path, maximum))
    private fun directory(path: Path) {
        if (!Files.exists(path, NOFOLLOW_LINKS)) {
            ReleasePrivateFiles.directory(path.parent)
            Files.createDirectory(path, PosixFilePermissions.asFileAttribute(mode))
            ReleasePrivateFiles.sync(path.parent)
        }
        ReleasePrivateFiles.directory(path)
    }
    private fun immutableCopy(source: Path, destination: Path, maximum: Int = 8192) {
        val raw = bytes(source, maximum)
        ReleasePrivateFiles.save(destination, raw) // CREATE_NEW, 0600, fsync; never rewrite a partial attempt
        require(digest(destination, maximum) == ReleaseLocks.sha256(raw))
    }
    /** This is a pure identity check. In legacy generations candidate and releaseCandidate
     * were controller distribution digests; equality alone never promotes them to full9. */
    internal fun boundCandidate(bundle: GenerationBundle, candidate: JsonObject,
        importedSource: Boolean = false): String {
        val full9 = NativeRestoredJourneys.canonicalCandidateSha256(candidate)
        require(sha.matches(full9) && bundle.request.candidateSha256 == full9 &&
            bundle.request.releaseCandidateSha256 == full9 &&
            (bundle.assemblySha256 != null || bundle.recoverySourceKopia != null) &&
            bundle.request.id.matches(Regex("q-[a-f0-9]{12}"))) { "No sealed full9 release candidate" }
        val pin = QualificationCanonicalTopology.require(bundle, restoredTarget = bundle.recoverySourceKopia != null)
        val binding = requireNotNull(pin.spec.fragmentBinding)
        QualificationPrivateTls.selectedManifest(binding)
        val controller = requireNotNull(binding.controllerSha256)
        require(sha.matches(controller) && controller != full9 &&
            pin.spec.name == "${bundle.request.id}-v2") { "Release candidate is not controller distribution authority" }
        if (importedSource) {
            val owner = requireNotNull(bundle.ownership)
            require(bundle.recoverySourceKopia == null && bundle.assemblySha256 == owner.contract.assemblySha256 &&
                SiteOwnerships.project(owner.assembly.request) == bundle.request)
        } else SiteOwnerships.checkSealed(bundle)
        return full9
    }
    private fun sealed(root: Path, bundle: GenerationBundle, bundleSha: String,
        candidate: JsonObject, phase: String): GenerationPin {
        require(root == GenerationRuntime.BASE.resolve(bundle.request.id) && sha.matches(bundleSha) &&
            ReleaseLocks.sha256(bytes(root.resolve("bundle.json"), 4194304)) == bundleSha &&
            json.decodeFromString<GenerationBundle>(bytes(root.resolve("bundle.json"), 4194304)
                .decodeToString(throwOnInvalidSequence = true)) == bundle)
        boundCandidate(bundle, candidate)
        val pin = QualificationCanonicalTopology.require(bundle, restoredTarget = phase == "RESTORE")
        require(pin.spec.fragmentBinding?.phase == phase &&
            (phase == "INSTALL") == (bundle.recoverySourceKopia == null))
        return pin
    }
    private fun keyIntent(bundle: GenerationBundle, bundleSha: String, pin: GenerationPin,
        candidateSha: String, invocation: String) = buildJsonObject {
        put("schemaVersion", 1); put("action", "CREATE_NEW_ORIGINAL_MEDIA_KEY")
        put("sourceGenerationId", bundle.request.id); put("sourceBundleSha256", bundleSha)
        put("releaseCandidateSha256", candidateSha)
        put("controllerDistributionSha256", requireNotNull(pin.spec.fragmentBinding?.controllerSha256))
        put("selectedManifestSha256", pin.manifestSha256); put("elementInvocationId", invocation)
    }
    /** Must run before the first Element browser effect under the original issuer lease. */
    fun issueInstallKey(generationRoot: Path, sealedBundle: GenerationBundle, bundleSha: String,
        full9AcceptanceBinding: JsonObject, elementInvocationId: String): ActivationInput {
        GenerationRuntime.requireHeldMatrixIssuerLease(sealedBundle.request.id, bundleSha, "INSTALL")
        require(caseId.matches(elementInvocationId))
        val pin = sealed(generationRoot, sealedBundle, bundleSha, full9AcceptanceBinding, "INSTALL")
        val root = generationRoot.resolve("matrix")
        directory(root); val clientRoot = root.resolve("original-client"); directory(clientRoot)
        val intent = clientRoot.resolve("media-key.intent.json")
        val key = clientRoot.resolve("media-key.hex")
        val result = clientRoot.resolve("media-key.result.json")
        require(listOf(intent, key, result).none { Files.exists(it, NOFOLLOW_LINKS) }) {
            "Original media key already attempted; reconcile rather than reissue"
        }
        val intentBytes = keyIntent(sealedBundle, bundleSha, pin,
            boundCandidate(sealedBundle, full9AcceptanceBinding), elementInvocationId).toString().encodeToByteArray()
        ReleasePrivateFiles.save(intent, intentBytes) // durable BEFORE random key creation/effect
        val secret = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val raw = secret.joinToString("") { "%02x".format(it.toInt() and 255) }.encodeToByteArray()
        secret.fill(0)
        ReleasePrivateFiles.save(key, raw)
        ReleasePrivateFiles.save(result, buildJsonObject {
            put("schemaVersion", 1); put("intentSha256", ReleaseLocks.sha256(intentBytes))
            put("keySha256", ReleaseLocks.sha256(raw)); put("keyBytes", 64)
        }.toString().encodeToByteArray())
        raw.fill(0)
        return input(key)
    }
    private fun media(root: Path, intent: JsonObject): ActivationInput {
        val clientRoot = root.resolve("matrix/original-client")
        val rawIntent = bytes(clientRoot.resolve("media-key.intent.json"))
        require(obj(rawIntent) == intent)
        val key = clientRoot.resolve("media-key.hex")
        val raw = bytes(key)
        val result = file(clientRoot.resolve("media-key.result.json"))
        require(raw.size == 64 && raw.decodeToString(throwOnInvalidSequence = true).matches(sha) &&
            result.keys == setOf("schemaVersion", "intentSha256", "keySha256", "keyBytes") &&
            result.getValue("schemaVersion").jsonPrimitive.int == 1 &&
            result.getValue("keyBytes").jsonPrimitive.int == 64 &&
            text(result, "intentSha256") == ReleaseLocks.sha256(rawIntent) &&
            text(result, "keySha256") == ReleaseLocks.sha256(raw))
        return ActivationInput(key.toString(), ReleaseLocks.sha256(raw))
    }
    /** Pure shape/fence check, shared by source and imported snapshot; missing files never
     * imply a valid unrotated chain. The ledger owns verification of acknowledged effects. */
    internal fun requireHeadShape(head: MatrixAcknowledgedHead, originalRefreshSha256: String) {
        require(head.globalSequence in 0..128 && head.androidCompletedGroups in 0..34 &&
            head.sourceGenerationId.matches(Regex("q-[a-f0-9]{12}")) &&
            head.generationId.matches(Regex("q-[a-f0-9]{12}")) &&
            head.androidActiveStep in 0..3 && sha.matches(head.sourceBundleSha256) &&
            sha.matches(head.releaseCandidateSha256) && sha.matches(head.controllerDistributionSha256) &&
            sha.matches(head.selectedManifestSha256) && head.controllerDistributionSha256 != head.releaseCandidateSha256 &&
            sha.matches(head.originalAccessSha256) &&
            sha.matches(head.latestAccessSha256) && sha.matches(head.latestRefreshSha256) &&
            head.lastResultSha256?.let(sha::matches) != false &&
            head.sourceElementInvocationId.matches(caseId) &&
            (head.lastActor == null || when (val actor = head.lastActor) {
                is MatrixSessionUse.AndroidStep -> actor.caseInvocationId.matches(caseId) &&
                    actor.groupStep in 1..4
                is MatrixSessionUse.LiveKitCase -> actor.caseInvocationId.matches(caseId)
                null -> false
            }) &&
            (head.principal == MatrixOriginalPrincipal.ORIGINAL_OWNER ||
                (head.androidCompletedGroups == 0 && head.androidActiveStep == 0 &&
                    head.lastActor !is MatrixSessionUse.AndroidStep)))
        when (head.state) {
            MatrixHeadState.VERIFIED_NO_ROTATIONS -> require(head.globalSequence == 0 &&
                head.androidCompletedGroups == 0 && head.androidActiveStep == 0 &&
                head.lastActor == null && head.lastResultSha256 == null &&
                head.originalAccessSha256 == head.latestAccessSha256 &&
                head.latestRefreshSha256 == originalRefreshSha256)
            MatrixHeadState.ACKNOWLEDGED_ENTRY -> require(head.globalSequence in 1..128 &&
                head.lastActor != null && head.lastResultSha256 != null)
        }
    }
    private fun originalHead(principal: MatrixOriginalPrincipal, invocation: String, source: String,
        generation: String, bundleSha: String, manifestSha: String, candidateSha: String,
        controllerSha: String, access: String, refresh: String) = MatrixAcknowledgedHead(principal,
        invocation, source, generation, bundleSha, manifestSha, candidateSha, controllerSha,
        MatrixHeadState.VERIFIED_NO_ROTATIONS, 0, 0, 0, null, access, access, refresh, null)
    private fun receiptSession(principal: MatrixOriginalPrincipal, root: Path, receipt: JsonObject,
        intent: JsonObject, observed: JsonObject, oracle: JsonObject, invocation: String,
        source: String, generation: String, bundleSha: String, manifestSha: String,
        releaseSha: String, controllerSha: String, imported: Boolean): MatrixOriginalSession {
        val owner = principal == MatrixOriginalPrincipal.ORIGINAL_OWNER
        val role = if (owner) "owner" else "reader"
        val prefix = if (owner) "owner" else "reader"
        val user = "@$role:matrix.datamancy.net"
        val expectedReceipt = setOf("schemaVersion", "invocationId", "phase", "sourceGenerationId",
            "targetGenerationId", "targetManifestSha256", "registeredClientId", "privateTokenPath",
            "privateTokenSha256", "privateRefreshPath", "privateRefreshSha256") +
            if (owner) setOf("ownerUserId", "ownerMasSubject", "ownerUpstreamSubject") else
                setOf("readerUserId", "readerMasSubject", "readerUpstreamSubject", "readerDeviceId", "roomId")
        val roomId = text(oracle, "roomId")
        require(receipt.keys == expectedReceipt && receipt.getValue("schemaVersion").jsonPrimitive.int == 1 &&
            text(receipt, "invocationId") == invocation && text(receipt, "phase") == "INSTALL" &&
            text(receipt, "sourceGenerationId") == source && text(receipt, "targetGenerationId") == source &&
            text(receipt, "targetManifestSha256") == manifestSha &&
            text(receipt, "registeredClientId") == client && room.matches(roomId) &&
            text(receipt, "${prefix}UserId") == user &&
            text(receipt, "${prefix}MasSubject").matches(subject) &&
            text(receipt, "${prefix}UpstreamSubject").isNotBlank() &&
            text(receipt, "privateTokenSha256").matches(sha) &&
            text(receipt, "privateRefreshSha256").matches(sha) &&
            text(receipt, "${prefix}UserId") == text(observed, "${prefix}SessionUserId") &&
            text(receipt, "${prefix}MasSubject") == text(observed, "${prefix}SessionMasSubject") &&
            text(receipt, "${prefix}UpstreamSubject") == text(observed, "${prefix}SessionUpstreamSubject") &&
            text(receipt, "privateTokenSha256") == text(observed, "${prefix}SessionSha256") &&
            text(receipt, "privateRefreshSha256") == text(observed, "${prefix}SessionRefreshSha256") &&
            text(observed, "${prefix}SessionClientId") == client)
        if (!owner) require(text(receipt, "roomId") == roomId &&
            text(observed, "readerSessionRoomId") == roomId &&
            text(receipt, "readerDeviceId") == text(observed, "readerSessionDeviceId") &&
            text(oracle, "readerSessionAccessSha256") == text(receipt, "privateTokenSha256") &&
            text(oracle, "readerSessionRefreshSha256") == text(receipt, "privateRefreshSha256") &&
            text(oracle, "readerSessionDeviceId") == text(receipt, "readerDeviceId"))
        val deviceId = text(observed, "${prefix}SessionDeviceId")
        require(device.matches(deviceId) &&
            text(observed, "${prefix}SessionDeviceCount").toInt() >= 1 &&
            text(receipt, "${prefix}MasSubject") == text(oracle,
                if (owner) "masSubject" else "masReaderSubject") &&
            text(receipt, "${prefix}UserId") == text(oracle,
                if (owner) "matrixOwnerId" else "matrixReaderId"))
        val expectedIntent = buildJsonObject {
            put("invocationId", invocation); put("clientId", client); put("issuer", issuer)
            put("${prefix}UserId", user); if (!owner) put("roomId", roomId)
        }
        require(intent == expectedIntent)
        val native = root.resolve("matrix/original-$role")
        val access = native.resolve("access.token")
        val refresh = native.resolve("refresh.token")
        if (!imported) {
            val old = Path.of(text(receipt, "privateTokenPath"))
            val oldRefresh = Path.of(text(receipt, "privateRefreshPath"))
            require(old.isAbsolute && old.normalize() == old && oldRefresh == old.resolveSibling(old.fileName.toString() + ".refresh") &&
                old.fileName.toString() == "$invocation-original-$role-session.token" &&
                old.parent == Path.of(text(file(root.resolve("matrix/original-case/context.json"), 4194304),
                    "credentialCustodyDirectory")) &&
                bytes(old).contentEquals(bytes(access)) && bytes(oldRefresh).contentEquals(bytes(refresh)))
        }
        val accessBytes = bytes(access)
        val refreshBytes = bytes(refresh)
        require(token.matches(accessBytes.decodeToString(throwOnInvalidSequence = true)) &&
            token.matches(refreshBytes.decodeToString(throwOnInvalidSequence = true)) &&
            !accessBytes.contentEquals(refreshBytes) &&
            ReleaseLocks.sha256(accessBytes) == text(receipt, "privateTokenSha256") &&
            ReleaseLocks.sha256(refreshBytes) == text(receipt, "privateRefreshSha256"))
        val start = originalHead(principal, invocation, source, generation, bundleSha,
            manifestSha, releaseSha, controllerSha, ReleaseLocks.sha256(accessBytes), ReleaseLocks.sha256(refreshBytes))
        requireHeadShape(start, ReleaseLocks.sha256(refreshBytes))
        return MatrixOriginalSession(principal, invocation, source, generation, bundleSha, manifestSha,
            releaseSha, controllerSha, roomId, user, text(receipt, "${prefix}MasSubject"),
            text(receipt, "${prefix}UpstreamSubject"), deviceId,
            digest(native.resolve("intent.json")), digest(native.resolve("receipt.json")),
            input(access), input(refresh), start)
    }
    private fun sourceOriginal(root: Path, bundle: GenerationBundle, bundleSha: String,
        candidate: JsonObject, imported: Boolean, sourceBundle: GenerationBundle = bundle): VerifiedMatrixOriginal {
        val original = root.resolve("matrix/original-case")
        val intentBytes = bytes(original.resolve("intent.json"), 1048576)
        val contextBytes = bytes(original.resolve("context.json"), 4194304)
        val resultBytes = bytes(original.resolve("result.json"), 1048576)
        val nativeBytes = bytes(original.resolve("native-result.json"), 1048576)
        val intent = obj(intentBytes); val context = obj(contextBytes); val result = obj(resultBytes)
        // The runner's native-result is its digest-only receipt, NOT the MAS observation.
        // Recovery must explicitly allowlist this seventh source artifact, otherwise refuse.
        val observedBytes = bytes(original.resolve("observation.json"), 1048576)
        val observed = obj(observedBytes)
        val oracle = file(original.resolve("original-oracle.json"), 1048576)
        val normalOracle = file(original.resolve("oracle.json"), 1048576)
        val source = sourceBundle.request.id
        val sourcePin = QualificationCanonicalTopology.require(sourceBundle)
        require(sourceBundle.recoverySourceKopia == null && sourcePin.spec.fragmentBinding?.phase == "INSTALL")
        val invocation = text(intent, "invocationId")
        val full9 = boundCandidate(sourceBundle, candidate, importedSource = imported)
        val controller = requireNotNull(sourcePin.spec.fragmentBinding?.controllerSha256)
        val sourceSha = if (imported) text(file(root.resolve("matrix/descriptor.json")), "sourceBundleSha256") else bundleSha
        require(!imported || sourceSha == bundle.recoverySourceKopia?.bundleSha256)
        val expectedKeyIntent = keyIntent(sourceBundle, sourceSha, sourcePin, full9, invocation)
        val key = media(root, expectedKeyIntent)
        val sourceManifest = sourcePin.manifestSha256
        require(caseId.matches(invocation) && text(intent, "serviceId") == "element" &&
            text(intent, "surface") == "HEADLESS" && text(intent, "variant") == "NATIVE" &&
            text(intent.getValue("binding").jsonObject, "phase") == "INSTALL" &&
            text(intent.getValue("binding").jsonObject, "generationId") == source &&
            intent.getValue("binding").jsonObject.getValue("candidate") == candidate &&
            text(intent, "contextSha256") == ReleaseLocks.sha256(contextBytes) &&
            result.getValue("invocation") == intent && result.getValue("passed").jsonPrimitive.boolean &&
            result.getValue("finished").jsonPrimitive.boolean && result.getValue("exitCode").jsonPrimitive.int == 0 &&
            text(result, "observationSha256") == ReleaseLocks.sha256(nativeBytes) &&
            text(result.getValue("artifactHashes").jsonObject, "matrix-original-observation.json") ==
                ReleaseLocks.sha256(observedBytes) &&
            text(result.getValue("artifactHashes").jsonObject, "oracle.json") == digest(original.resolve("oracle.json"), 1048576) &&
            obj(nativeBytes).getValue("oracle") == normalOracle &&
            observed.getValue("oracle") == normalOracle.getValue("feature") &&
            oracle.getValue("sourceContainers") == normalOracle.getValue("sourceContainers") &&
            text(context, "originalClientMediaKeyFile") == (if (imported)
                // Historical original path is compared as text only, never opened on RESTORE.
                GenerationRuntime.BASE.resolve(source).resolve("matrix/original-client/media-key.hex").toString()
                else key.path) &&
            text(oracle, "mediaKeySha256") == key.sha256 &&
            text(oracle, "sourceGenerationId") == source &&
            text(oracle, "sourceRecipeSha256") == sourceManifest &&
            text(oracle, "matrixUserId") == "@owner:matrix.datamancy.net" &&
            text(oracle, "matrixOwnerId") == "@owner:matrix.datamancy.net" &&
            text(oracle, "matrixReaderId") == "@reader:matrix.datamancy.net" &&
            text(oracle, "roomId") == text(normalOracle.getValue("feature").jsonObject, "room") &&
            text(oracle, "sourceDeployment") == sourcePin.spec.name &&
            obj(nativeBytes).getValue("assertions").jsonObject.values.all { it.jsonPrimitive.boolean })
        val ownerReceiptBytes = bytes(root.resolve("matrix/original-owner/receipt.json"))
        val readerReceiptBytes = bytes(root.resolve("matrix/original-reader/receipt.json"))
        require(text(result.getValue("artifactHashes").jsonObject, "matrix-original-owner-session.json") ==
            ReleaseLocks.sha256(ownerReceiptBytes) &&
            text(result.getValue("artifactHashes").jsonObject, "matrix-original-reader-session.json") ==
            ReleaseLocks.sha256(readerReceiptBytes))
        val owner = receiptSession(MatrixOriginalPrincipal.ORIGINAL_OWNER, root, obj(ownerReceiptBytes),
            file(root.resolve("matrix/original-owner/intent.json")), observed, oracle, invocation, source,
            bundle.request.id, sourceSha, sourceManifest, full9, controller, imported)
        val reader = receiptSession(MatrixOriginalPrincipal.ORIGINAL_READER, root, obj(readerReceiptBytes),
            file(root.resolve("matrix/original-reader/intent.json")), observed, oracle, invocation, source,
            bundle.request.id, sourceSha, sourceManifest, full9, controller, imported)
        require(owner.masSubject != reader.masSubject && owner.upstreamSubject != reader.upstreamSubject &&
            owner.deviceId != reader.deviceId && owner.originalAccess.sha256 != reader.originalAccess.sha256 &&
            owner.originalRefresh.sha256 != reader.originalRefresh.sha256 && owner.roomId == reader.roomId)
        if (imported) {
            val descriptor = file(root.resolve("matrix/descriptor.json"))
            require(descriptor.keys == setOf("schemaVersion", "sourceGenerationId", "sourceBundleSha256",
                "sourceElementInvocationId", "releaseCandidateSha256", "controllerDistributionSha256",
                "selectedManifestSha256", "roomId", "mediaKeySha256", "ownerHeadSha256",
                "readerHeadSha256", "originalOracleSha256") &&
                descriptor.getValue("schemaVersion").jsonPrimitive.int == 1 &&
                text(descriptor, "sourceGenerationId") == source &&
                text(descriptor, "sourceBundleSha256") == sourceSha &&
                text(descriptor, "sourceElementInvocationId") == invocation &&
                text(descriptor, "releaseCandidateSha256") == full9 &&
                text(descriptor, "controllerDistributionSha256") == controller &&
                text(descriptor, "selectedManifestSha256") == sourceManifest &&
                text(descriptor, "roomId") == owner.roomId &&
                text(descriptor, "mediaKeySha256") == key.sha256 &&
                text(descriptor, "ownerHeadSha256") == digest(root.resolve("matrix/sessions/owner/head.json")) &&
                text(descriptor, "readerHeadSha256") == digest(root.resolve("matrix/sessions/reader/head.json")) &&
                text(descriptor, "originalOracleSha256") == digest(original.resolve("original-oracle.json"), 1048576))
        }
        return VerifiedMatrixOriginal(owner, reader, key)
    }
    /** Complete source case first, then copy EXACT raw bytes into generation-owned capsule selection.
     * An interrupted copy leaves a partial source and permanently fences capture/reissue. */
    fun verifyCompletedInstall(generationRoot: Path, sealedBundle: GenerationBundle, bundleSha: String,
        elementCaseDir: Path, full9AcceptanceBinding: JsonObject): VerifiedMatrixOriginal {
        GenerationRuntime.requireHeldMatrixIssuerLease(sealedBundle.request.id, bundleSha, "INSTALL")
        val pin = sealed(generationRoot, sealedBundle, bundleSha, full9AcceptanceBinding, "INSTALL")
        ReleasePrivateFiles.directory(elementCaseDir)
        val context = file(elementCaseDir.resolve("context.json"), 4194304)
        val intent = file(elementCaseDir.resolve("intent.json"), 1048576)
        val invocation = text(intent, "invocationId")
        require(caseId.matches(invocation) &&
            text(context, "originalClientMediaKeyFile") == generationRoot.resolve("matrix/original-client/media-key.hex").toString())
        media(generationRoot, keyIntent(sealedBundle, bundleSha, pin,
            boundCandidate(sealedBundle, full9AcceptanceBinding), invocation))
        val custody = Path.of(text(context, "credentialCustodyDirectory"))
        ReleasePrivateFiles.directory(custody)
        val root = generationRoot.resolve("matrix")
        directory(root); val original = root.resolve("original-case"); directory(original)
        for (name in listOf("intent.json", "context.json", "result.json", "native-result.json", "oracle.json"))
            immutableCopy(elementCaseDir.resolve(name), original.resolve(name), 4194304)
        immutableCopy(Path.of(text(context, "originalMatrixOracleFile")), original.resolve("original-oracle.json"), 1048576)
        immutableCopy(elementCaseDir.resolve("matrix-original-observation.json"),
            original.resolve("observation.json"), 1048576)
        for (role in listOf("owner", "reader")) {
            val dest = root.resolve("original-$role"); directory(dest)
            val base = custody.resolve("$invocation-original-$role-session.token")
            immutableCopy(base.resolveSibling(base.fileName.toString() + ".intent.json"), dest.resolve("intent.json"))
            immutableCopy(elementCaseDir.resolve("matrix-original-$role-session.json"), dest.resolve("receipt.json"))
            immutableCopy(base, dest.resolve("access.token"))
            immutableCopy(base.resolveSibling(base.fileName.toString() + ".refresh"), dest.resolve("refresh.token"))
        }
        return sourceOriginal(generationRoot, sealedBundle, bundleSha, full9AcceptanceBinding, false)
    }
    /** Subsequent INSTALL cases read genuine current heads under the existing owner issuer
     * lease; a missing or uncertain journal is never replaced by a new original session. */
    fun readCompletedInstall(generationRoot: Path, sealedBundle: GenerationBundle, bundleSha: String,
        full9AcceptanceBinding: JsonObject): VerifiedMatrixOriginal {
        GenerationRuntime.requireHeldMatrixIssuerLease(sealedBundle.request.id, bundleSha, "INSTALL")
        sealed(generationRoot, sealedBundle, bundleSha, full9AcceptanceBinding, "INSTALL")
        val verified = sourceOriginal(generationRoot, sealedBundle, bundleSha, full9AcceptanceBinding, false)
        val ownerHead = QualificationMatrixSessionRefresh.currentHead(verified.owner)
        val readerHead = QualificationMatrixSessionRefresh.currentHead(verified.reader)
        requireHeadShape(ownerHead, verified.owner.originalRefresh.sha256)
        requireHeadShape(readerHead, verified.reader.originalRefresh.sha256)
        return verified.copy(owner = verified.owner.copy(head = ownerHead),
            reader = verified.reader.copy(head = readerHead))
    }
    /** Read-only source selection under the existing capture lease, not the issuer lease.
     * Apps validates both complete ledgers and the current acknowledged heads; any unknown
     * issuer ACK fences capture. Recovery holds the lease through capsule payload selection. */
    fun readOriginalForCapture(generationRoot: Path, sealedBundle: GenerationBundle, bundleSha: String,
        full9AcceptanceBinding: JsonObject): VerifiedMatrixOriginal {
        GenerationRuntime.requireHeldMatrixCaptureLease(sealedBundle.request.id, bundleSha)
        sealed(generationRoot, sealedBundle, bundleSha, full9AcceptanceBinding, "INSTALL")
        val verified = sourceOriginal(generationRoot, sealedBundle, bundleSha, full9AcceptanceBinding, false)
        val ownerHead = QualificationMatrixSessionRefresh.captureHead(verified.owner, bundleSha)
        val readerHead = QualificationMatrixSessionRefresh.captureHead(verified.reader, bundleSha)
        requireHeadShape(ownerHead, verified.owner.originalRefresh.sha256)
        requireHeadShape(readerHead, verified.reader.originalRefresh.sha256)
        require(ownerHead.sourceBundleSha256 == bundleSha && readerHead.sourceBundleSha256 == bundleSha &&
            ownerHead.generationId == sealedBundle.request.id && readerHead.generationId == sealedBundle.request.id)
        return verified.copy(owner = verified.owner.copy(head = ownerHead),
            reader = verified.reader.copy(head = readerHead))
    }
    /** Pure authenticated-prefix readback: imported original receipts contain historical
     * strings, not paths to reopen. Neither import nor C1 readback owns an issuer lease. */
    private fun imported(targetRoot: Path, targetBundle: GenerationBundle, candidate: JsonObject,
        originalBundle: GenerationBundle, manifest: CapsuleManifest): VerifiedMatrixOriginal {
        val targetSha = ReleaseLocks.sha256(bytes(targetRoot.resolve("bundle.json"), 4194304))
        sealed(targetRoot, targetBundle, targetSha, candidate, "RESTORE")
        val sourceSha = manifest.bundleSha256
        require(manifest.generation == originalBundle.request.id &&
            originalBundle.request.id != targetBundle.request.id &&
            targetBundle.recoverySourceKopia?.generation == originalBundle.request.id &&
            targetBundle.recoverySourceKopia?.bundleSha256 == sourceSha &&
            boundCandidate(originalBundle, candidate, importedSource = true) == boundCandidate(targetBundle, candidate))
        MatrixControllerPayloads.validate(manifest) // exact fixed namespace, 128/role, 64 MiB
        val names = manifest.controllerFiles.filter { it.startsWith("controller/matrix/") }
        require(names.isNotEmpty() && names.containsAll(listOf("controller/matrix/descriptor.json",
            "controller/matrix/original-case/observation.json",
            "controller/matrix/sessions/owner/head.json", "controller/matrix/sessions/reader/head.json")) &&
            names.all { name -> manifest.files.single { it.name == name }.let { declaration ->
                val raw = bytes(targetRoot.resolve(name.removePrefix("controller/")),
                    MatrixControllerPayloads.limit(name).toInt())
                ReleaseLocks.sha256(raw) == declaration.sha256 && raw.size.toLong() == declaration.bytes
            } })
        val verified = sourceOriginal(targetRoot, targetBundle, targetSha, candidate, true, originalBundle)
        val targetManifestSha = QualificationCanonicalTopology.require(targetBundle, restoredTarget = true).manifestSha256
        val ownerHead = QualificationMatrixSessionRefresh.verifyImportedPrefix(verified.owner, sourceSha)
        val readerHead = QualificationMatrixSessionRefresh.verifyImportedPrefix(verified.reader, sourceSha)
        requireHeadShape(ownerHead, verified.owner.originalRefresh.sha256)
        requireHeadShape(readerHead, verified.reader.originalRefresh.sha256)
        require(ownerHead.generationId == targetBundle.request.id && readerHead.generationId == targetBundle.request.id &&
            ownerHead.sourceBundleSha256 == sourceSha && readerHead.sourceBundleSha256 == sourceSha &&
            ownerHead.sourceGenerationId == originalBundle.request.id &&
            readerHead.sourceGenerationId == originalBundle.request.id &&
            ownerHead.releaseCandidateSha256 == verified.owner.releaseCandidateSha256 &&
            readerHead.releaseCandidateSha256 == verified.reader.releaseCandidateSha256 &&
            ownerHead.selectedManifestSha256 == targetManifestSha &&
            readerHead.selectedManifestSha256 == targetManifestSha)
        return verified.copy(owner = verified.owner.copy(head = ownerHead),
            reader = verified.reader.copy(head = readerHead))
    }
    /** Recovery calls this only after GenerationRecovery authenticated the Kopia capsule
     * and CREATE_NEW-copied both source bytes and all fixed controller/matrix members. */
    fun verifyImportedOriginal(targetRoot: Path, authenticatedSource: RecoveredGeneration,
        targetBundle: GenerationBundle, full9AcceptanceBinding: JsonObject): VerifiedMatrixOriginal {
        require(authenticatedSource.check.generation == authenticatedSource.bundle.request.id &&
            authenticatedSource.check.bundleSha256 == authenticatedSource.manifest.bundleSha256 &&
            authenticatedSource.check.kopiaSnapshotId == targetBundle.recoverySourceKopia?.snapshotId &&
            authenticatedSource.manifest == json.decodeFromString<CapsuleManifest>(
                bytes(targetRoot.resolve("matrix/import-manifest.json"), 4194304).decodeToString(throwOnInvalidSequence = true)) &&
            authenticatedSource.bundle == json.decodeFromString<GenerationBundle>(
                bytes(targetRoot.resolve("matrix/import-source-bundle.json"), 4194304).decodeToString(
                    throwOnInvalidSequence = true)) &&
            ReleaseLocks.sha256(bytes(targetRoot.resolve("matrix/import-source-bundle.json"), 4194304)) ==
                authenticatedSource.check.bundleSha256 &&
            ReleaseLocks.sha256(bytes(targetRoot.resolve("matrix/import-manifest.json"), 4194304)) ==
                targetBundle.recoverySourceKopia?.manifestSha256)
        return imported(targetRoot, targetBundle, full9AcceptanceBinding, authenticatedSource.bundle,
            authenticatedSource.manifest)
    }
    /** Recovery import has no acceptance caller candidate: derive it from authenticated
     * imported original Element intent, and reject any mismatch with BOTH sealed bundles. */
    fun parseImportedForImport(targetRoot: Path, authenticatedSource: RecoveredGeneration,
        targetBundle: GenerationBundle): VerifiedMatrixOriginal {
        val original = file(targetRoot.resolve("matrix/original-case/intent.json"), 1048576)
        val candidate = original.getValue("binding").jsonObject.getValue("candidate").jsonObject
        return verifyImportedOriginal(targetRoot, authenticatedSource, targetBundle, candidate)
    }
    /** C1 has no RecoveredGeneration. Read ONLY target-local bytes whose exact source and
     * manifest digests are already in the owner-authenticated completed import evidence. */
    fun readbackImportedOriginal(targetRoot: Path, targetBundle: GenerationBundle,
        full9AcceptanceBinding: JsonObject): VerifiedMatrixOriginal {
        val snapshot = requireNotNull(targetBundle.recoverySourceKopia)
        val targetSha = ReleaseLocks.sha256(bytes(targetRoot.resolve("bundle.json"), 4194304))
        val stage = json.decodeFromString<GenerationOutcome>(bytes(targetRoot.resolve("stage.result.json"))
            .decodeToString(throwOnInvalidSequence = true))
        val source = json.decodeFromString<KopiaSnapshotReceipt>(bytes(targetRoot.resolve("recovery.source.json"))
            .decodeToString(throwOnInvalidSequence = true))
        val check = json.decodeFromString<GenerationRecoveryCheck>(bytes(targetRoot.resolve("recovery.check.json"))
            .decodeToString(throwOnInvalidSequence = true))
        val originalBytes = bytes(targetRoot.resolve("matrix/import-source-bundle.json"), 4194304)
        val manifestBytes = bytes(targetRoot.resolve("matrix/import-manifest.json"), 4194304)
        require(stage.action == "restore-import" && stage.passed && stage.failureType == null &&
            stage.bundleSha256 == targetSha && source == snapshot &&
            check.generation == snapshot.generation && check.bundleSha256 == snapshot.bundleSha256 &&
            check.capsule == snapshot.id && check.kopiaSnapshotId == snapshot.snapshotId &&
            check.kopiaReceiptSha256 == KopiaGenerationStore.receiptHash(snapshot) &&
            ReleaseLocks.sha256(originalBytes) == snapshot.bundleSha256 &&
            ReleaseLocks.sha256(manifestBytes) == snapshot.manifestSha256 &&
            !check.functionalRestoreVerified)
        return imported(targetRoot, targetBundle, full9AcceptanceBinding,
            json.decodeFromString<GenerationBundle>(originalBytes.decodeToString(throwOnInvalidSequence = true)),
            json.decodeFromString<CapsuleManifest>(manifestBytes.decodeToString(throwOnInvalidSequence = true)))
    }
}

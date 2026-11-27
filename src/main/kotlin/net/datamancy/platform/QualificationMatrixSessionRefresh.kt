package net.datamancy.platform

import java.io.ByteArrayInputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLEncoder
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.*

/** One-use MAS refresh chain; a missing acknowledgement is terminal, never retried.
 * Rotated refresh bytes live only in generation-owner custody, not /case or QClient. */
internal object QualificationMatrixSessionRefresh {
    private val json = Json { ignoreUnknownKeys = false }
    private val token = Regex("[A-Za-z0-9._~+/=-]{40,8192}")
    private val hex = Regex("[a-f0-9]{64}")
    private const val host = "matrix-auth.datamancy.net"
    data class Issued(val access: ByteArray, val sourceAccessSha256: String, val sequence: Int)
    private const val maxEntriesPerPrincipal = 128

    /** One global issuer order, but Android's four-step group is a separate ordinal.
     * The returned head is only a proposed transition; issuer acknowledgement is
     * required before it can be installed as a current head. */
    internal fun nextHead(head: MatrixAcknowledgedHead, actor: MatrixSessionUse): MatrixAcknowledgedHead {
        require(head.globalSequence in 0 until maxEntriesPerPrincipal &&
            head.androidCompletedGroups in 0..8 && head.androidActiveStep in 0..3 &&
            (head.state == MatrixHeadState.VERIFIED_NO_ROTATIONS) == (head.globalSequence == 0) &&
            (head.globalSequence != 0 || head.lastActor == null && head.lastResultSha256 == null) &&
            (head.globalSequence == 0 || head.lastActor != null && head.lastResultSha256?.matches(hex) == true)) {
            "Invalid original Matrix head or exhausted issuer budget"
        }
        val nextGroups: Int
        val nextStep: Int
        when (actor) {
            is MatrixSessionUse.AndroidStep -> {
                require(head.principal == MatrixOriginalPrincipal.ORIGINAL_OWNER &&
                    actor.groupStep in 1..4 && actor.groupStep == head.androidActiveStep + 1 &&
                    actor.caseInvocationId.matches(Regex("case-[a-f0-9-]{36}")))
                if (actor.groupStep == 1) require(head.androidCompletedGroups < 8)
                if (actor.groupStep > 1) require((head.lastActor as? MatrixSessionUse.AndroidStep)
                    ?.caseInvocationId == actor.caseInvocationId)
                else require(head.lastActor !is MatrixSessionUse.AndroidStep ||
                    (head.lastActor as MatrixSessionUse.AndroidStep).groupStep == 4)
                nextGroups = head.androidCompletedGroups + if (actor.groupStep == 4) 1 else 0
                nextStep = if (actor.groupStep == 4) 0 else actor.groupStep
            }
            is MatrixSessionUse.LiveKitCase -> {
                require(actor.caseInvocationId.matches(Regex("case-[a-f0-9-]{36}")) &&
                    head.androidActiveStep == 0 &&
                    head.lastActor != actor &&
                    head.principal in setOf(MatrixOriginalPrincipal.ORIGINAL_OWNER, MatrixOriginalPrincipal.ORIGINAL_READER))
                nextGroups = head.androidCompletedGroups
                nextStep = 0
            }
        }
        return head.copy(state = MatrixHeadState.ACKNOWLEDGED_ENTRY,
            globalSequence = head.globalSequence + 1, androidCompletedGroups = nextGroups,
            androidActiveStep = nextStep, lastActor = actor)
    }
    /** Pure case boundary: eight distinct four-refresh Android cases share one rotating
     * credential. A partial case cannot be bypassed and an old invocation cannot replay. */
    internal fun nextOrdinal(count: Int, previousActor: String?, actor: String,
        expectedSequence: Int): Int {
        require(count in 0..31 && actor.matches(Regex("case-[a-f0-9-]{36}")) &&
            (count == 0) == (previousActor == null) && expectedSequence in 1..4 &&
            expectedSequence == count % 4 + 1 &&
            (count == 0 || if (count % 4 == 0) previousActor != actor else previousActor == actor)) {
            "Unacknowledged or replayed Android refresh group"
        }
        return count + 1
    }
    private fun root(generation: String, nativeInvocation: String): Path {
        val parent = GenerationRuntime.BASE.resolve(generation).resolve("qualification-matrix-sessions")
        if (!Files.exists(parent, NOFOLLOW_LINKS)) {
            ReleasePrivateFiles.directory(parent.parent)
            Files.createDirectory(parent, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            ReleasePrivateFiles.sync(parent.parent)
        }
        ReleasePrivateFiles.directory(parent)
        val source = parent.resolve(nativeInvocation)
        if (!Files.exists(source, NOFOLLOW_LINKS)) {
            Files.createDirectory(source, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            ReleasePrivateFiles.sync(parent)
        }
        ReleasePrivateFiles.directory(source)
        return source
    }
    fun confirm(generation: String, nativeInvocation: String, androidInvocation: String,
        sequence: Int, accessSha256: String, sourceAccessSha256: String,
        selectedManifestSha256: String) {
        require(sequence in 1..4 && listOf(accessSha256,sourceAccessSha256,selectedManifestSha256)
            .all(hex::matches))
        val dir = root(generation,nativeInvocation)
        val names = Files.list(dir).use { stream -> stream.map { it.fileName.toString() }.toList() }
        require(names.size in 4..128 && names.size % 4 == 0)
        val count = names.size / 4
        require(count in 1..32 && (count - 1) % 4 + 1 == sequence &&
            (1..count).all { n -> listOf("intent","result","access","refresh").all { ext ->
                "%04d.$ext".format(n) in names } }) {
            "Unacknowledged owner refresh effect cannot supply an Android session"
        }
        var previous: String? = null
        var group: String? = null
        val seen = mutableSetOf<String>()
        for (n in 1..count) {
            val prefix = "%04d".format(n)
            val intentBytes = ReleasePrivateFiles.read(dir.resolve("$prefix.intent"),8192)
            val result = json.parseToJsonElement(ReleasePrivateFiles.read(dir.resolve("$prefix.result"),8192)
                .decodeToString(throwOnInvalidSequence = true)).jsonObject
            val effect = json.parseToJsonElement(intentBytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
            val actor = effect.getValue("androidInvocationId").jsonPrimitive.content
            if ((n - 1) % 4 == 0) {
                require(actor.matches(Regex("case-[a-f0-9-]{36}")) && seen.add(actor) &&
                    (n == 1 || previous != null)) { "Android case attempted to replay a prior refresh group" }
                group = actor
            }
            require(actor == group &&
                effect.getValue("nativeInvocationId").jsonPrimitive.content == nativeInvocation &&
                effect.getValue("generationId").jsonPrimitive.content == generation &&
                effect.getValue("sourceAccessSha256").jsonPrimitive.content == sourceAccessSha256 &&
                effect.getValue("selectedManifestSha256").jsonPrimitive.content == selectedManifestSha256 &&
                (previous == null || effect.getValue("priorRefreshSha256").jsonPrimitive.content == previous) &&
                result.getValue("androidInvocationId").jsonPrimitive.content == actor &&
                result.getValue("intentSha256").jsonPrimitive.content == ReleaseLocks.sha256(intentBytes) &&
                result.getValue("accessSha256").jsonPrimitive.content == ReleaseLocks.sha256(
                    ReleasePrivateFiles.read(dir.resolve("$prefix.access"),8192)) &&
                result.getValue("refreshSha256").jsonPrimitive.content == ReleaseLocks.sha256(
                    ReleasePrivateFiles.read(dir.resolve("$prefix.refresh"),8192)))
            previous = result.getValue("refreshSha256").jsonPrimitive.content
        }
        require(group == androidInvocation && json.parseToJsonElement(ReleasePrivateFiles.read(
            dir.resolve("%04d.result".format(count)),8192).decodeToString(throwOnInvalidSequence = true))
            .jsonObject.getValue("accessSha256").jsonPrimitive.content == accessSha256) {
            "Current target bearer is not the last acknowledged owner refresh"
        }
    }
    private fun journal(source: MatrixOriginalSession): Path = GenerationRuntime.BASE
        .resolve(source.generationId).resolve("matrix/sessions/")
        .resolve(if (source.principal == MatrixOriginalPrincipal.ORIGINAL_OWNER) "owner" else "reader")
    private fun actorJson(actor: MatrixSessionUse): JsonObject = buildJsonObject {
        when (actor) {
            is MatrixSessionUse.AndroidStep -> {
                put("kind", "ANDROID_OWNER"); put("caseInvocationId", actor.caseInvocationId)
                put("groupStep", actor.groupStep)
            }
            is MatrixSessionUse.LiveKitCase -> {
                put("kind", "LIVEKIT_CASE"); put("caseInvocationId", actor.caseInvocationId)
            }
        }
    }
    private fun actor(value: JsonObject): MatrixSessionUse = when (value.getValue("kind").jsonPrimitive.content) {
        "ANDROID_OWNER" -> {
            require(value.keys == setOf("kind", "caseInvocationId", "groupStep"))
            MatrixSessionUse.AndroidStep(value.getValue("caseInvocationId").jsonPrimitive.content,
                value.getValue("groupStep").jsonPrimitive.int)
        }
        "LIVEKIT_CASE" -> {
            require(value.keys == setOf("kind", "caseInvocationId"))
            MatrixSessionUse.LiveKitCase(value.getValue("caseInvocationId").jsonPrimitive.content)
        }
        else -> error("Unknown original Matrix principal use")
    }
    /** Stable wire for Recovery's immutable capture-derived head.json. Never rewrite it. */
    internal fun snapshot(head: MatrixAcknowledgedHead): JsonObject = buildJsonObject {
        put("principal", head.principal.name); put("sourceElementInvocationId", head.sourceElementInvocationId)
        put("sourceGenerationId", head.sourceGenerationId); put("generationId", head.generationId)
        put("sourceBundleSha256", head.sourceBundleSha256)
        put("selectedManifestSha256", head.selectedManifestSha256)
        put("releaseCandidateSha256", head.releaseCandidateSha256)
        put("controllerDistributionSha256", head.controllerDistributionSha256)
        put("state", head.state.name); put("globalSequence", head.globalSequence)
        put("androidCompletedGroups", head.androidCompletedGroups)
        put("androidActiveStep", head.androidActiveStep)
        put("lastActor", head.lastActor?.let(::actorJson) ?: JsonNull)
        put("originalAccessSha256", head.originalAccessSha256)
        put("latestAccessSha256", head.latestAccessSha256)
        put("latestRefreshSha256", head.latestRefreshSha256)
        put("lastResultSha256", head.lastResultSha256?.let(::JsonPrimitive) ?: JsonNull)
    }
    private fun sourceBytes(input: ActivationInput): ByteArray = ReleasePrivateFiles.read(Path.of(input.path),8192).also {
        require(ReleaseLocks.sha256(it) == input.sha256 && token.matches(it.decodeToString(
            throwOnInvalidSequence = true)))
    }
    private fun record(source: MatrixOriginalSession, prior: MatrixAcknowledgedHead,
        use: MatrixSessionUse, next: MatrixAcknowledgedHead) = buildJsonObject {
        put("schemaVersion", 1); put("principal", source.principal.name)
        put("sourceElementInvocationId", source.sourceElementInvocationId)
        put("sourceGenerationId", source.sourceGenerationId); put("generationId", next.generationId)
        put("sourceBundleSha256", source.sourceBundleSha256)
        put("selectedManifestSha256", next.selectedManifestSha256)
        put("releaseCandidateSha256", source.releaseCandidateSha256)
        put("controllerDistributionSha256", source.controllerDistributionSha256)
        put("globalSequence", next.globalSequence); put("use", actorJson(use))
        put("priorHeadSha256", prior.lastResultSha256 ?: source.originalReceiptSha256)
        put("priorRefreshSha256", prior.latestRefreshSha256)
        put("originalAccessSha256", source.originalAccess.sha256)
    }
    private fun entry(directory: Path, number: Int, ext: String) = directory.resolve("%06d.$ext".format(number))
    private fun ensureDirectory(path: Path, generation: Path) {
        require(path.startsWith(generation) && path != generation)
        if (!Files.exists(path,NOFOLLOW_LINKS)) {
            if (path.parent != generation) ensureDirectory(path.parent,generation)
            ReleasePrivateFiles.directory(path.parent)
            Files.createDirectory(path,PosixFilePermissions.asFileAttribute(
                PosixFilePermissions.fromString("rwx------")))
            ReleasePrivateFiles.sync(path.parent)
        }
        ReleasePrivateFiles.directory(path)
    }
    /** Reconstruct the complete issuer-acknowledged chain, never trusting a head.json
     * without its entire immutable four-file prefix. An incomplete intent fences it. */
    internal fun currentHead(source: MatrixOriginalSession): MatrixAcknowledgedHead {
        val phase = if (source.generationId == source.sourceGenerationId) "INSTALL" else "RESTORE"
        val targetSha = ReleaseLocks.sha256(ReleasePrivateFiles.read(GenerationRuntime.BASE
            .resolve(source.generationId).resolve("bundle.json"),4194304))
        GenerationRuntime.requireHeldMatrixIssuerLease(source.generationId,targetSha,phase,
            if (phase == "RESTORE") source.sourceGenerationId else null)
        return validateHead(source)
    }
    /** Capture reuses its actual owner/generation lease, NEVER an issuer-lease spoof. */
    internal fun captureHead(source: MatrixOriginalSession, sourceBundleSha256: String): MatrixAcknowledgedHead {
        GenerationRuntime.requireHeldMatrixCaptureLease(source.generationId,sourceBundleSha256)
        require(source.generationId == source.sourceGenerationId &&
            source.sourceBundleSha256 == sourceBundleSha256 &&
            ReleaseLocks.sha256(ReleasePrivateFiles.read(GenerationRuntime.BASE.resolve(source.generationId)
                .resolve("bundle.json"),4194304)) == sourceBundleSha256)
        return validateHead(source)
    }
    /** Pure import-time validation: caller must have authenticated the recovered capsule
     * before constructing this owner-only session. No issuer lease exists at import. */
    internal fun verifyImportedPrefix(source: MatrixOriginalSession,
        sourceBundleSha256: String): MatrixAcknowledgedHead {
        require(source.generationId != source.sourceGenerationId &&
            source.sourceBundleSha256 == sourceBundleSha256)
        return validateHead(source)
    }
    /** An imported target must carry its authenticated captured head even at zero rotations. */
    internal fun requireLedgerPresence(source: MatrixOriginalSession, directoryPresent: Boolean,
        capturedHeadPresent: Boolean) {
        if (source.generationId != source.sourceGenerationId)
            require(directoryPresent && capturedHeadPresent) { "Imported Matrix head missing" }
    }
    /** Same byte-for-byte four-file validator for capture, import and issuer; no lease acquired. */
    private fun validateHead(source: MatrixOriginalSession): MatrixAcknowledgedHead {
        val access = sourceBytes(source.originalAccess)
        val refresh = sourceBytes(source.originalRefresh)
        val targetBundle = GenerationRuntime.BASE.resolve(source.generationId).resolve("bundle.json")
        val targetManifest = if (source.generationId == source.sourceGenerationId)
            source.selectedManifestSha256 else json.decodeFromString<GenerationBundle>(
                ReleasePrivateFiles.read(targetBundle,4194304).decodeToString(
                    throwOnInvalidSequence = true)).members.single().manifestSha256
        require(!access.contentEquals(refresh) && source.head.principal == source.principal &&
            source.head.sourceElementInvocationId == source.sourceElementInvocationId &&
            source.head.sourceGenerationId == source.sourceGenerationId &&
            source.head.generationId == source.generationId &&
            source.head.sourceBundleSha256 == source.sourceBundleSha256 &&
            source.head.selectedManifestSha256 in setOf(source.selectedManifestSha256,targetManifest) &&
            source.head.releaseCandidateSha256 == source.releaseCandidateSha256 &&
            source.head.controllerDistributionSha256 == source.controllerDistributionSha256 &&
            source.head.originalAccessSha256 == source.originalAccess.sha256)
        var head = source.head.copy(state = MatrixHeadState.VERIFIED_NO_ROTATIONS, globalSequence = 0,
            generationId = source.sourceGenerationId,selectedManifestSha256 = source.selectedManifestSha256,
            androidCompletedGroups = 0, androidActiveStep = 0, lastActor = null,
            latestAccessSha256 = source.originalAccess.sha256,
            latestRefreshSha256 = source.originalRefresh.sha256, lastResultSha256 = null)
        QualificationMatrixOriginalCustody.requireHeadShape(head,source.originalRefresh.sha256)
        val dir = journal(source)
        val directoryPresent = Files.exists(dir, NOFOLLOW_LINKS)
        requireLedgerPresence(source, directoryPresent,
            directoryPresent && Files.exists(dir.resolve("head.json"), NOFOLLOW_LINKS))
        if (!directoryPresent) {
            require(source.generationId == source.sourceGenerationId && source.head == head) {
                "Imported Matrix head absent"
            }
            return head // ONLY the authenticated explicit original zero-state, not an absent-dir inference.
        }
        ReleasePrivateFiles.directory(dir)
        val names = Files.list(dir).use { it.map { path -> path.fileName.toString() }.toList() }
        val saved = if ("head.json" in names) json.parseToJsonElement(
            ReleasePrivateFiles.read(dir.resolve("head.json"),8192)
                .decodeToString(throwOnInvalidSequence = true)).jsonObject
        else { require(source.generationId == source.sourceGenerationId) {
            "Authenticated imported Matrix head missing"
        }; null }
        val files = names.filterNot { it == "head.json" }
        require(files.size % 4 == 0 && files.size / 4 <= maxEntriesPerPrincipal &&
            files.all { it.matches(Regex("[0-9]{6}\\.(?:intent\\.json|result\\.json|access\\.token|refresh\\.token)")) }) {
            "Partial or foreign Matrix refresh effect"
        }
        val count = files.size / 4
        require((1..count).all { n -> listOf("intent.json","result.json","access.token","refresh.token")
            .all { ext -> "%06d.$ext".format(n) in files } })
        val seenAndroid = mutableSetOf<String>(); val seenLiveKit = mutableSetOf<String>()
        if (saved != null && saved.getValue("globalSequence").jsonPrimitive.int == 0) {
            require(saved == snapshot(head))
            head = head.copy(generationId = source.generationId,selectedManifestSha256 = targetManifest)
            if (source.head.state == MatrixHeadState.ACKNOWLEDGED_ENTRY)
                require(source.head == head) { "Factory head differs from authenticated imported zero prefix" }
        }
        for (n in 1..count) {
            val intentBytes = ReleasePrivateFiles.read(entry(dir,n,"intent.json"),8192)
            val intent = json.parseToJsonElement(intentBytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
            val use = actor(intent.getValue("use").jsonObject)
            if (use is MatrixSessionUse.AndroidStep && use.groupStep == 1)
                require(seenAndroid.add(use.caseInvocationId)) { "Replayed Android group" }
            if (use is MatrixSessionUse.LiveKitCase)
                require(seenLiveKit.add(use.caseInvocationId)) { "Replayed LiveKit case" }
            val next = nextHead(head,use)
            require(intent == record(source,head,use,next)) { "Original Matrix prior-head link changed" }
            val resultBytes = ReleasePrivateFiles.read(entry(dir,n,"result.json"),8192)
            val result = json.parseToJsonElement(resultBytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
            val newAccess = ReleasePrivateFiles.read(entry(dir,n,"access.token"),8192)
            val newRefresh = ReleasePrivateFiles.read(entry(dir,n,"refresh.token"),8192)
            require(token.matches(newAccess.decodeToString(throwOnInvalidSequence = true)) &&
                token.matches(newRefresh.decodeToString(throwOnInvalidSequence = true)) &&
                !newAccess.contentEquals(newRefresh) &&
                ReleaseLocks.sha256(newRefresh) != head.latestRefreshSha256 &&
                result == buildJsonObject {
                    put("intentSha256",ReleaseLocks.sha256(intentBytes))
                    put("priorHeadSha256",head.lastResultSha256 ?: source.originalReceiptSha256)
                    put("globalSequence",n); put("accessSha256",ReleaseLocks.sha256(newAccess))
                    put("refreshSha256",ReleaseLocks.sha256(newRefresh))
                }) { "Unacknowledged original Matrix issuer mutation" }
            head = next.copy(latestAccessSha256 = ReleaseLocks.sha256(newAccess),
                latestRefreshSha256 = ReleaseLocks.sha256(newRefresh),
                lastResultSha256 = ReleaseLocks.sha256(resultBytes))
            if (saved != null && saved.getValue("globalSequence").jsonPrimitive.int == n) {
                require(saved == snapshot(head)) { "Imported head differs from acknowledged prefix" }
                head = head.copy(generationId = source.generationId,selectedManifestSha256 = targetManifest)
                if (source.head.state == MatrixHeadState.ACKNOWLEDGED_ENTRY)
                    require(source.head == head) { "Factory head differs from authenticated imported prefix" }
            }
        }
        if (saved != null) require(saved.getValue("globalSequence").jsonPrimitive.int in 0..count)
        if (source.head.state == MatrixHeadState.ACKNOWLEDGED_ENTRY) require(
            source.head.globalSequence <= count && (saved != null ||
                source.head.globalSequence != count || source.head == head))
        return head
    }
    fun confirmHead(source: MatrixOriginalSession, expected: MatrixAcknowledgedHead): MatrixAcknowledgedHead =
        currentHead(source).also { require(it == expected) { "Current Matrix head differs from expected receipt" } }

    /** Historical Android case receipts remain usable after a later LiveKit mutation;
     * this reads the complete shared ledger and selects exactly that original step. */
    internal fun confirmAndroid(source: MatrixOriginalSession, stepActor: MatrixSessionUse.AndroidStep,
        accessSha256: String) {
        require(source.principal == MatrixOriginalPrincipal.ORIGINAL_OWNER && accessSha256.matches(hex))
        currentHead(source) // Entire immutable imported/current chain must be valid first.
        val dir = journal(source)
        val names = Files.list(dir).use { it.map { p -> p.fileName.toString() }.toList() }
        val count = (names.size - if ("head.json" in names) 1 else 0) / 4
        val matches = (1..count).filter { n ->
            val intent = json.parseToJsonElement(ReleasePrivateFiles.read(entry(dir,n,"intent.json"),8192)
                .decodeToString(throwOnInvalidSequence = true)).jsonObject
            actor(intent.getValue("use").jsonObject) == stepActor &&
                ReleaseLocks.sha256(ReleasePrivateFiles.read(entry(dir,n,"access.token"),8192)) == accessSha256
        }
        require(matches.size == 1) { "Android step is not an acknowledged original issuer result" }
    }
    private fun issueTyped(source: MatrixOriginalSession, use: MatrixSessionUse,
        expected: MatrixAcknowledgedHead, roots: ActivationInput, bundle: GenerationBundle,
        pin: GenerationPin, bundleSha: String): Issued {
        val phase = if (source.generationId == source.sourceGenerationId) "INSTALL" else "RESTORE"
        GenerationRuntime.requireHeldMatrixIssuerLease(source.generationId,bundleSha,phase,
            if (phase == "RESTORE") source.sourceGenerationId else null)
        require(bundle.request.id == source.generationId && pin.spec.name == "${source.generationId}-v2" &&
            bundleSha == ReleaseLocks.sha256(ReleasePrivateFiles.read(GenerationRuntime.BASE
                .resolve(source.generationId).resolve("bundle.json"),4194304)))
        require(currentHead(source) == expected) { "Issuer head advanced; do not reuse refresh" }
        val proposed = nextHead(expected,use)
        val dir = journal(source)
        if (!Files.exists(dir,NOFOLLOW_LINKS)) {
            require(phase == "INSTALL" && expected.state == MatrixHeadState.VERIFIED_NO_ROTATIONS)
            ensureDirectory(dir,GenerationRuntime.BASE.resolve(source.generationId))
        }
        val previous = if (expected.globalSequence == 0) sourceBytes(source.originalRefresh) else
            ReleasePrivateFiles.read(entry(dir,expected.globalSequence,"refresh.token"),8192)
        require(ReleaseLocks.sha256(previous) == expected.latestRefreshSha256)
        val intent = record(source,expected,use,proposed)
        val n = proposed.globalSequence
        ReleasePrivateFiles.save(entry(dir,n,"intent.json"),json.encodeToString(intent).encodeToByteArray())
        val (access,refresh) = post(previous,roots,bundle,source.generationId,pin,bundleSha)
        ReleasePrivateFiles.save(entry(dir,n,"access.token"),access)
        ReleasePrivateFiles.save(entry(dir,n,"refresh.token"),refresh)
        ReleasePrivateFiles.save(entry(dir,n,"result.json"),buildJsonObject {
            put("intentSha256",ReleaseLocks.sha256(ReleasePrivateFiles.read(entry(dir,n,"intent.json"),8192)))
            put("priorHeadSha256",expected.lastResultSha256 ?: source.originalReceiptSha256)
            put("globalSequence",n); put("accessSha256",ReleaseLocks.sha256(access))
            put("refreshSha256",ReleaseLocks.sha256(refresh))
        }.toString().encodeToByteArray())
        require(currentHead(source).globalSequence == n)
        return Issued(access,source.originalAccess.sha256,
            if (use is MatrixSessionUse.AndroidStep) use.groupStep else n)
    }
    fun issueAndroid(source: MatrixOriginalSession, actor: MatrixSessionUse.AndroidStep,
        expected: MatrixAcknowledgedHead, roots: ActivationInput, bundle: GenerationBundle,
        pin: GenerationPin, bundleSha: String): Issued {
        require(source.principal == MatrixOriginalPrincipal.ORIGINAL_OWNER)
        return issueTyped(source,actor,expected,roots,bundle,pin,bundleSha)
    }
    fun issueLiveKit(source: MatrixOriginalSession, actor: MatrixSessionUse.LiveKitCase,
        expected: MatrixAcknowledgedHead, roots: ActivationInput, bundle: GenerationBundle,
        pin: GenerationPin, bundleSha: String): Issued = issueTyped(source,actor,expected,roots,bundle,pin,bundleSha)

    /** Legacy source-host lookup is intentionally unavailable: a RESTORE must use
     * the authenticated imported flat prefix and its explicit capture-derived head. */
    fun inheritedRefresh(sourceGeneration: String, nativeInvocation: String,
        originalAccessSha256: String, originalRefresh: ByteArray,
        sourceManifestSha256: String): ByteArray = error("Imported Matrix custody required; source-host lookup forbidden")
    private fun post(refresh: ByteArray, roots: ActivationInput, bundle: GenerationBundle,
        generation: String, pin: GenerationPin, bundleSha: String): Pair<ByteArray,ByteArray> {
        val verified = CanonicalCaddyServedLeafReadback(GenerationRuntime.BASE.resolve(generation),
            bundle, bundleSha, QualificationPrivateTls.selectedManifest(
                requireNotNull(pin.spec.fragmentBinding))).verify(host)
        val receipt = json.parseToJsonElement(ReleasePrivateFiles.read(Path.of(verified.path), 8192)
            .decodeToString(throwOnInvalidSequence = true)).jsonObject
        val endpoint = java.net.URI(CanonicalCaddyServedLeafReadback(GenerationRuntime.BASE.resolve(generation),
            bundle, bundleSha, QualificationPrivateTls.selectedManifest(
                requireNotNull(pin.spec.fragmentBinding))).verifiedPrivateEndpoint(host))
        val masRoot = CanonicalCaddyCaseTlsBundle(GenerationRuntime.BASE.resolve(generation), bundle,
            bundleSha, QualificationPrivateTls.selectedManifest(requireNotNull(pin.spec.fragmentBinding)))
            .verify(setOf(host))
        val caddy = QualificationMatrixActor.selectedProcess(pin.spec, pin.runtimeFingerprint, "caddy")
        val address = QualificationRssIngressSource.address(endpoint.toString(), caddy.getValue("networks")
            .jsonObject.getValue("p0v3-live-${pin.spec.name}-ingress-control").jsonPrimitive.content,
            receipt.getValue("privateNetwork").jsonPrimitive.content, receipt.getValue("caSha256").jsonPrimitive.content,
            masRoot.sha256, receipt.getValue("servedLeafDerSha256").jsonPrimitive.content,
            receipt.getValue("servedLeafDerSha256").jsonPrimitive.content)
        val selectedRoots = ReleasePrivateFiles.read(Path.of(roots.path), 65536)
        require(ReleaseLocks.sha256(selectedRoots) == roots.sha256)
        val ca = ReleasePrivateFiles.read(Path.of(masRoot.path), 65536)
        require(ReleaseLocks.sha256(ca) == masRoot.sha256 &&
            receipt.getValue("caSha256").jsonPrimitive.content == masRoot.sha256 &&
            selectedRoots.decodeToString(throwOnInvalidSequence = true).contains(
                ca.decodeToString(throwOnInvalidSequence = true).trim()))
        val cert = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(ca)) as X509Certificate
        cert.checkValidity()
        val store = KeyStore.getInstance("PKCS12").apply { load(null,null); setCertificateEntry("selected-mas",cert) }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
        val tls = SSLContext.getInstance("TLS").apply { init(null,trust.trustManagers,null) }
        val body = "grant_type=refresh_token&client_id=01J00000000000000000000001&refresh_token=" +
            URLEncoder.encode(refresh.decodeToString(throwOnInvalidSequence = true), Charsets.UTF_8)
        require(body.length in 100..16384)
        val socket = Socket().apply { connect(InetSocketAddress(address,443), 7000) }
        (tls.socketFactory.createSocket(socket,host,443,true) as SSLSocket).use { connection ->
            connection.soTimeout = 8000
            connection.sslParameters = connection.sslParameters.apply {
                endpointIdentificationAlgorithm = "HTTPS"; serverNames = listOf(SNIHostName(host))
            }
            connection.startHandshake()
            require(ReleaseLocks.sha256((connection.session.peerCertificates.first() as X509Certificate).encoded) ==
                receipt.getValue("servedLeafDerSha256").jsonPrimitive.content)
            val headers = "POST /oauth2/token HTTP/1.1\r\nHost: $host\r\n" +
                "Content-Type: application/x-www-form-urlencoded\r\nAccept: application/json\r\n" +
                "Accept-Encoding: identity\r\nContent-Length: ${body.toByteArray().size}\r\nConnection: close\r\n\r\n"
            connection.outputStream.write(headers.toByteArray(Charsets.US_ASCII))
            connection.outputStream.write(body.toByteArray(Charsets.US_ASCII)); connection.outputStream.flush()
            val bytes = connection.inputStream.readNBytes(65537)
            require(bytes.size in 20..65536 && connection.inputStream.read() == -1)
            val separator = "\r\n\r\n".toByteArray()
            val pivot = (0..bytes.size - separator.size).firstOrNull { i -> separator.indices.all {
                bytes[i + it] == separator[it] } } ?: error("MAS response framing uncertain")
            require(pivot in 12..8192)
            val headerText = bytes.copyOfRange(0,pivot).decodeToString(throwOnInvalidSequence = true)
            require(headerText.startsWith("HTTP/1.1 200 ")) {
                "MAS refresh response uncertain; original intent retained"
            }
            val lines = headerText.split("\r\n").drop(1)
            require(lines.size in 1..64 && lines.all {
                it.matches(Regex("[A-Za-z0-9-]{1,60}: [^\\r\\n]{0,1024}")) })
            val responseHeaders = lines.associate { it.substringBefore(':').lowercase() to it.substringAfter(':').trim() }
            require(responseHeaders.size == lines.size && responseHeaders["transfer-encoding"] in setOf(null,"chunked") &&
                !("transfer-encoding" in responseHeaders && "content-length" in responseHeaders))
            val wire = bytes.copyOfRange(pivot + 4,bytes.size)
            val bodyBytes = if (responseHeaders["transfer-encoding"] == "chunked") {
                val output = java.io.ByteArrayOutputStream()
                var offset = 0
                while (true) {
                    val end = (offset until wire.size - 1).firstOrNull { i ->
                        wire[i] == 13.toByte() && wire[i+1] == 10.toByte() }
                        ?: error("Uncertain MAS chunk framing")
                    require(end - offset in 1..8)
                    val length = wire.copyOfRange(offset,end).decodeToString().toInt(16)
                    require(length in 0..65536 && output.size() + length <= 65536)
                    offset = end + 2
                    require(offset + length + 2 <= wire.size &&
                        wire[offset+length] == 13.toByte() && wire[offset+length+1] == 10.toByte())
                    if (length == 0) {
                        require(offset + 2 == wire.size)
                        break
                    }
                    output.write(wire,offset,length); offset += length + 2
                }
                output.toByteArray()
            } else wire.also { require(responseHeaders["content-length"] == null ||
                responseHeaders.getValue("content-length").toInt() == it.size) }
            val response = json.parseToJsonElement(bodyBytes
                .decodeToString(throwOnInvalidSequence = true)).jsonObject
            require(response.getValue("token_type").jsonPrimitive.content.equals("Bearer",true) &&
                response.getValue("expires_in").jsonPrimitive.long >= 900) {
                "MAS access lifetime cannot cover a bounded owner-verified Android segment"
            }
            val access = response.getValue("access_token").jsonPrimitive.content
            val next = response.getValue("refresh_token").jsonPrimitive.content
            require(access.matches(token) && next.matches(token) && next != access && next !=
                refresh.decodeToString(throwOnInvalidSequence = true))
            return access.encodeToByteArray() to next.encodeToByteArray()
        }
    }
    /** Old untyped issuer cannot fork the OWNER refresh. C1 must supply the
     * Social factory's authenticated original/imported principal handle. */
    fun issue(generation: String, nativeInvocation: String, androidInvocation: String,
        sourceAccess: ByteArray, sourceRefresh: ByteArray, roots: ActivationInput,
        bundle: GenerationBundle, pin: GenerationPin, bundleSha: String,
        expectedSequence: Int = 1): Issued = error("Typed Matrix principal and single shared head required")
}

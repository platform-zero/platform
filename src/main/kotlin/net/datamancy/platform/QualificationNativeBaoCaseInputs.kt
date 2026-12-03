package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.HexFormat
import java.util.UUID
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** CASE_PREPARE consumer only. Does not enroll callers, establish transport, or mint custody evidence. */
internal object QualificationNativeBaoCaseInputs {
    private val hash = Regex("[a-f0-9]{64}")
    private val generationId = Regex("q-[a-f0-9]{12}")
    private val json = Json { encodeDefaults = true; ignoreUnknownKeys = false }
    const val admissionField = "nativeBaoPrincipalAdmissionSha256"
    const val custodyField = "nativeBaoCallerCustodySha256"
    const val parityCustodyField = "nativeBaoParityCustodySha256"
    const val parityKey = "human-agent-authorization--workflow--headless--native"
    const val parityProfile = "private-native-bao-principal-parity-fixture-v2"

    data class Selection(val surface: String, val variant: String, val url: String, val mode: QualificationExecutionMode) {
        val key get() = "keykeeper--workflow--${surface.lowercase()}--${variant.lowercase()}"
        val web get() = mode == QualificationExecutionMode.QCLIENT_RUNNER
    }
    private val cli = Selection("HEADLESS", "NATIVE", NativeBaoCandidate.ORIGIN, QualificationExecutionMode.HOST_NATIVE)
    private val ui = Selection("WEB", "BROWSER", NativeBaoCandidate.UI, QualificationExecutionMode.QCLIENT_RUNNER)

    fun select(definition: JsonObject, mode: QualificationExecutionMode): Selection? {
        if (definition["serviceId"] != JsonPrimitive("keykeeper")) return null
        val files = definition["runnerFiles"]?.jsonArray.orEmpty()
        val nativeRunner = JsonPrimitive("runners/keykeeper_bao.py") in files
        if (!nativeRunner && definition["url"] !in listOf(JsonPrimitive(cli.url), JsonPrimitive(ui.url))) return null
        val selected = listOf(cli, ui).singleOrNull {
            definition["surface"] == JsonPrimitive(it.surface) && definition["variant"] == JsonPrimitive(it.variant) &&
                definition["url"] == JsonPrimitive(it.url) && mode == it.mode
        }
        require(selected != null && nativeRunner && definition["journey"] == JsonPrimitive("workflow") &&
            definition["runner"] == JsonPrimitive("scripts/qualified-runner.py") &&
            definition["adapter"] == JsonPrimitive("runners/keykeeper-native.py")) { "Wrong native Bao case selector" }
        return selected
    }

    fun selectParity(definition: JsonObject, mode: QualificationExecutionMode): Boolean {
        if (definition["serviceId"] != JsonPrimitive("human-agent-authorization")) return false
        val files = definition["runnerFiles"]?.jsonArray.orEmpty()
        // Withdrawn inventory rows may retain runner files for historical receipts, but no endpoint.
        if (definition["url"] == null && definition["implementedPhases"]?.jsonArray?.isEmpty() == true) return false
        val closure = listOf("runners/human_agent_bao.py", "runners/keykeeper_bao.py", "runners/d05_identity_common.py")
        if (definition["url"] != JsonPrimitive(cli.url) && JsonPrimitive(closure.first()) !in files) return false
        require(mode == QualificationExecutionMode.HOST_NATIVE && definition["url"] == JsonPrimitive(cli.url) &&
            definition["surface"] == JsonPrimitive(cli.surface) && definition["variant"] == JsonPrimitive(cli.variant) &&
            definition["journey"] == JsonPrimitive("workflow") && definition["runner"] == JsonPrimitive("scripts/qualified-runner.py") &&
            definition["adapter"] == JsonPrimitive("runners/human-agent-authorization-native.py") &&
            closure.all { JsonPrimitive(it) in files }) { "Wrong native Bao principal parity selector" }
        return true
    }

    /** Fixed-slot producer contract, pinned by the controller's protected phase context map.
     * Human identities are two enrolled realm subjects; only their scoped credential file hashes
     * are accepted. In particular this cannot carry root/app tokens, raw passwords or seed values. */
    @Serializable data class Caller(val subject: String, val entityId: String, val username: String, val passwordSha256: String,
        val totpSha256: String)
    @Serializable data class Custody(val schemaVersion: Int, val recipe: String, val generation: String,
        val bundleSha256: String, val runtimeFingerprint: String, val phase: String, val evidenceKey: String,
        val issuer: String, val clientId: String, val authMount: String, val role: String, val applicationGroup: String,
        val applicationGroupId: String,
        val member: Caller, val outsider: Caller, val observerSha256: String, val browserSha256: String, val baoSha256: String?)

    @Serializable data class JwtCaller(val subject: String, val entityId: String, val clientSecretSha256: String)
    @Serializable data class ParityCustody(val schemaVersion: Int, val recipe: String, val profile: String, val generation: String,
        val bundleSha256: String, val runtimeFingerprint: String, val phase: String, val groupId: String,
        val oidc: Caller, val jwt: JwtCaller, val controlSha256: String, val observerSha256: String,
        val assignmentSha256: String?, val keycloakCaSha256: String, val keycloakLeafSha256: String, val browserSha256: String)

    data class OwnerInput(val generation: String, val bundleSha256: String, val runtimeFingerprint: String,
        val phase: String, val ca: ByteArray, val leafSha256: String)
    data class Recovery(val snapshot: KopiaSnapshotReceipt, val originalIssuerSha256: String,
        val originalOracle: JsonObject, val memberName: String)

    @Serializable data class PrincipalReadback(val subject: String, val entityId: String, val aliasId: String,
        val mountAccessor: String)
    @Serializable data class Admission(val schemaVersion: Int, val recipe: String, val generation: String,
        val bundleSha256: String, val runtimeFingerprint: String, val phase: String, val evidenceKey: String,
        val fixtureCustodySha256: String, val originalSetupObservedSha256: String, val groupId: String,
        val oidc: PrincipalReadback, val jwt: PrincipalReadback?,
        val outsider: PrincipalReadback?, val authenticationSha256: String, val roleGrantSha256: String,
        val nativeAuditSha256: String)
    @Serializable data class LoginEvidence(val requestId: String, val actor: PrincipalReadback)
    @Serializable data class AuthenticationEvidence(val issuer: String, val role: String, val sessionPolicy: String,
        val sessionCeilingSeconds: Int, val logins: List<LoginEvidence>)
    @Serializable data class GrantEvidence(val requestId: String, val groupId: String, val policy: String,
        val memberEntityIds: List<String>)
    @Serializable data class AuditEvidence(val device: String, val logRaw: Boolean,
        val observedLogins: List<LoginEvidence>, val observedGrantReadRequestId: String)

    /** Reopen the setup owner's redacted native readbacks by fixed slot. This does not perform
     * authentication, audit correlation, or turn setup intent into acknowledged evidence. */
    fun admit(owner: OwnerInput, root: Path, key: String, original: JsonObject,
        originalSetup: BaoPrincipalSetupResult): JsonObject {
        val parity = key == parityKey
        require(parity || key in setOf(cli.key, ui.key))
        val field = if (parity) parityCustodyField else custodyField
        require(original.keys == setOf(field, admissionField)) { "Protected V2 admission and fixture custody pins required" }
        val slot = root.resolve("qualification-native-bao").resolve(key)
        fun reopen(name: String, expected: String, limit: Int): ByteArray {
            require(hash.matches(expected)) { "Invalid V2 owner evidence pin" }
            val file = slot.resolve(name)
            require(Files.exists(file, NOFOLLOW_LINKS)) { "Missing V2 owner evidence: $name" }
            return ReleasePrivateFiles.read(file, limit).also {
                require(it.isNotEmpty() && ReleaseLocks.sha256(it) == expected) { "V2 owner evidence digest changed: $name" }
            }
        }
        val admission = canonical<Admission>(reopen("principal-admission.result.json",
            original.getValue(admissionField).jsonPrimitive.content, 8192))
        val fixturePin = original.getValue(field).jsonPrimitive.content
        val peer = requireNotNull(if (parity) admission.jwt else admission.outsider)
        require(admission.schemaVersion == 2 && admission.recipe == NativeBaoPrincipalCandidate.RECIPE &&
            admission.generation == owner.generation && admission.bundleSha256 == owner.bundleSha256 &&
            admission.runtimeFingerprint == owner.runtimeFingerprint && admission.phase == owner.phase &&
            admission.evidenceKey == key && admission.fixtureCustodySha256 == fixturePin &&
            admission.originalSetupObservedSha256 == originalSetup.observedSha256 && admission.groupId == originalSetup.appGroupId &&
            (admission.jwt != null) == parity && (admission.outsider == null) == parity &&
            listOf(admission.groupId, admission.oidc.subject, admission.oidc.entityId, admission.oidc.aliasId,
                peer.subject, peer.entityId, peer.aliasId).all(::canonicalUuid) &&
            admission.oidc.subject != peer.subject && admission.oidc.entityId != peer.entityId &&
            admission.oidc.aliasId != peer.aliasId &&
            listOf(admission.oidc.mountAccessor, peer.mountAccessor).all { it.matches(Regex("[A-Za-z0-9_-]{8,128}")) } &&
            (admission.oidc.mountAccessor != peer.mountAccessor) == parity) { "Foreign V2 native principal admission" }
        val custody = reopen(if (parity) "parity-custody.result.json" else "caller-custody.result.json", fixturePin, 8192)
        fun matches(readback: PrincipalReadback, subject: String, entity: String) =
            readback.subject == subject && readback.entityId == entity
        require(if (parity) {
            val state = canonical<ParityCustody>(custody)
            state.keycloakCaSha256 == originalSetup.issuerCaSha256 && state.groupId == admission.groupId &&
                matches(admission.oidc, state.oidc.subject, state.oidc.entityId) &&
                matches(peer, state.jwt.subject, state.jwt.entityId)
        } else {
            val state = canonical<Custody>(custody)
            state.applicationGroupId == admission.groupId && matches(admission.oidc, state.member.subject, state.member.entityId) &&
                matches(peer, state.outsider.subject, state.outsider.entityId)
        }) { "V2 fixture actors differ from native readback" }
        val authentication = canonical<AuthenticationEvidence>(reopen("authentication.readback.json", admission.authenticationSha256, 65536))
        val grant = canonical<GrantEvidence>(reopen("role-grant.readback.json", admission.roleGrantSha256, 65536))
        val audit = canonical<AuditEvidence>(reopen("native-audit.readback.json", admission.nativeAuditSha256, 65536))
        val requestIds = authentication.logins.map { it.requestId } + grant.requestId
        require(authentication.issuer == NativeBaoCandidate.ISSUER && authentication.role == NativeBaoPrincipalCandidate.LOGIN_ROLE &&
            authentication.sessionPolicy == NativeBaoPrincipalCandidate.SESSION &&
            authentication.sessionCeilingSeconds == NativeBaoPrincipalCandidate.SESSION_SECONDS &&
            authentication.logins.map { it.actor } == listOf(admission.oidc, peer) &&
            requestIds.all(::canonicalUuid) && requestIds.toSet().size == requestIds.size) { "V2 authentication readback differs from setup scope" }
        require(grant.groupId == admission.groupId && grant.policy == NativeBaoPrincipalCandidate.POLICY &&
            grant.memberEntityIds.all(::canonicalUuid) && grant.memberEntityIds.toSet().size == grant.memberEntityIds.size &&
            (if (parity) grant.memberEntityIds.toSet() == setOf(admission.oidc.entityId, peer.entityId)
                else admission.oidc.entityId in grant.memberEntityIds && peer.entityId !in grant.memberEntityIds)) {
            "V2 native group grant readback differs from fixture scope"
        }
        require(audit.device == "private/" && !audit.logRaw && audit.observedLogins == authentication.logins &&
            audit.observedGrantReadRequestId == grant.requestId) { "V2 native audit lacks correlated request readback" }
        return JsonObject(original - admissionField)
    }

    /** Exact bound configuration, not a claim of served TLS or Bao process readiness. */
    fun ownerInput(generation: String, bundleSha256: String, phase: String, sealed: GenerationPin,
        runtimeDirectory: Path): OwnerInput {
        val spec = sealed.spec
        val binding = requireNotNull(spec.fragmentBinding)
        require(binding.recipe == NativeBaoPrincipalCandidate.RECIPE && binding.phase == phase &&
            spec.name == "$generation-v2" && runtimeDirectory.fileName.toString() == spec.name &&
            spec.processes.none { it.id in setOf("keeper", "keeper-trust-init") } &&
            setOf("bao", "keycloak").all { service -> spec.processes.count { it.id == service && !it.oneShot } == 1 }) {
            "Native Bao case requires the separate native Bao projection"
        }
        fun configured(name: String) = ReleasePrivateFiles.read(runtimeDirectory.resolve(name), 65536).also {
            require(ReleaseLocks.sha256(it) == sealed.inputHashes[name]) { "Native Bao configured input changed" }
        }
        val hcl = configured("bao.hcl").decodeToString(throwOnInvalidSequence = true)
        require(hcl.lineSequence().filter { it.trimStart().startsWith("ui =") }.toList() == listOf("ui = true") &&
            hcl.lineSequence().filter { it.trimStart().startsWith("api_addr =") }.toList() ==
                listOf("api_addr = \"${NativeBaoCandidate.ORIGIN}\""))
        val ca = configured("bao-ca.pem")
        val factory = CertificateFactory.getInstance("X.509")
        val issuer = factory.generateCertificates(ca.inputStream()).single() as X509Certificate
        val leaf = factory.generateCertificates(configured("bao-web.pem").inputStream()).single() as X509Certificate
        require(issuer.basicConstraints >= 0 && leaf.issuerX500Principal == issuer.subjectX500Principal &&
            leaf.subjectAlternativeNames.orEmpty().any { it[0] == 2 && it[1] == "bao" })
        leaf.verify(issuer.publicKey)
        return OwnerInput(generation, bundleSha256, sealed.runtimeFingerprint, phase, ca, ReleaseLocks.sha256(leaf.encoded))
    }

    private fun checkedTool(path: Path, expected: String): JsonObject {
        require(path.isAbsolute && path.normalize() == path && path.toRealPath() == path &&
            Files.isRegularFile(path, NOFOLLOW_LINKS) && Files.isExecutable(path) &&
            Files.size(path) in 1..(512L * 1024 * 1024) && hash.matches(expected))
        val md = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path, NOFOLLOW_LINKS).use { input ->
            val buffer = ByteArray(65536)
            var size = 0L
            while (true) {
                val count = input.read(buffer)
                if (count == -1) break
                size += count
                require(size <= 512L * 1024 * 1024)
                md.update(buffer, 0, count)
            }
        }
        require(HexFormat.of().formatHex(md.digest()) == expected) { "Native Bao case tool changed" }
        return pin(path, expected)
    }

    private fun canonicalUuid(value: String) = runCatching { UUID.fromString(value).toString() }.getOrNull() == value &&
        value != "00000000-0000-0000-0000-000000000000"

    private fun pin(path: Path, sha: String) = buildJsonObject {
        put("path", path.toString()); put("sha256", sha)
    }
    private inline fun <reified T> canonical(raw: ByteArray): T {
        val value = try { json.decodeFromString<T>(raw.decodeToString(throwOnInvalidSequence = true)) }
        catch (_: IllegalArgumentException) { throw IllegalArgumentException("Malformed native Bao owner metadata") }
        require(raw.contentEquals(json.encodeToString(value).encodeToByteArray())) { "Noncanonical native Bao owner metadata" }
        return value
    }

    private fun requireKeykeeperOracle(evidence: Recovery, selection: Selection, custody: Custody) {
        val oracle = evidence.originalOracle
        val kind = if (selection.web) "ui" else "cli"
        val callers = JsonArray(listOf(custody.applicationGroupId, custody.member.subject, custody.member.entityId,
            custody.outsider.subject, custody.outsider.entityId).map(::JsonPrimitive))
        require(oracle["identitySha256"]?.jsonPrimitive?.content?.let(hash::matches) == true &&
            oracle["callersSha256"] == JsonPrimitive(ReleaseLocks.sha256(callers.toString().encodeToByteArray())) &&
            oracle["path"]?.jsonPrimitive?.content?.matches(Regex("demos/acceptance-$kind-[a-f0-9]{24}")) == true) {
            "Native Bao restore requires the original same-surface caller oracle"
        }
    }

    private fun recoveryBytes(root: Path, owner: OwnerInput, evidence: Recovery): Map<String, ByteArray> {
        val source = evidence.snapshot
        val oracle = evidence.originalOracle
        require(evidence.memberName == "${owner.generation}-v2" && source.generation != owner.generation &&
            hash.matches(evidence.originalIssuerSha256) && oracle["schemaVersion"] == JsonPrimitive(2) &&
            oracle["generationId"] == JsonPrimitive(source.generation) &&
            oracle["sourceBundleSha256"] == JsonPrimitive(source.bundleSha256))
        KopiaGenerationStore.validate(source)
        val snapshot = json.encodeToString(source).encodeToByteArray()
        val snapshotSha = KopiaGenerationStore.receiptHash(source)
        require(ReleaseLocks.sha256(snapshot) == snapshotSha)
        val custodyRoot = root.resolve("bao-custody")
        fun bytes(name: String) = ReleasePrivateFiles.read(custodyRoot.resolve("${owner.generation}-$name.json"), 8192)
        val planRaw = bytes("local-age-decrypt.intent")
        val resultRaw = bytes("local-age-decrypt.result")
        val unsealRaw = bytes("restore-unseal.result")
        val plan = canonical<BaoLocalAgeGrantPlan>(planRaw)
        val age = canonical<BaoLocalAgeDecryptResult>(resultRaw)
        val unseal = canonical<BaoRestoredUnsealResult>(unsealRaw)
        val startRaw = ReleasePrivateFiles.read(root.resolve("quadlet-member-${evidence.memberName}-bao.result.json"), 8192)
        val start = canonical<QuadletMemberStart>(startRaw)
        require(plan.sourceGeneration == source.generation && plan.targetGeneration == owner.generation &&
            plan.snapshotSha256 == snapshotSha && plan.originalIssuerResultSha256 == evidence.originalIssuerSha256 &&
            listOf(plan.ciphertext.sha256, plan.originalInitSha256, plan.localAgeIdentitySha256, plan.recipientSha256)
                .all(hash::matches) && plan.ciphertext.path == root.parent.resolve(source.generation)
                .resolve("bao-custody/${source.generation}-original-init.age").toString() &&
            age == BaoLocalAgeDecryptResult(sourceGeneration = source.generation, targetGeneration = owner.generation,
                snapshotSha256 = snapshotSha, encryptedArchiveSha256 = plan.ciphertext.sha256,
                originalInitSha256 = plan.originalInitSha256, decryptedOriginalInitSha256 = plan.originalInitSha256,
                localAgeIdentitySha256 = plan.localAgeIdentitySha256, recipientSha256 = plan.recipientSha256,
                originalIssuerResultSha256 = evidence.originalIssuerSha256) &&
            start.schemaVersion == 1 && start.bundleSha256 == owner.bundleSha256 && start.member == evidence.memberName &&
            start.process == "bao" && start.status.id == "bao" && start.status.state == "running" &&
            start.status.exitCode == null && hash.matches(start.containerId) && hash.matches(start.installedAuditSha256) &&
            unseal == BaoRestoredUnsealResult(owner.generation, owner.bundleSha256, evidence.originalIssuerSha256,
                ReleaseLocks.sha256(planRaw), start.containerId, ReleaseLocks.sha256(startRaw),
                ReleaseLocks.sha256(owner.ca), owner.leafSha256)) { "Native Bao restore custody does not bind this target" }
        return mapOf("snapshot" to snapshot, "localAgePlan" to planRaw, "localAgeResult" to resultRaw, "unsealResult" to unsealRaw)
    }

    /** Emits precisely the adapter schema (no generic bundleSha256/caFile/startup fields).
     * Metadata copies only. Credential bytes stay in owner custody; WEB needs a separately admitted
     * read-only client projection of the same four enrolled input paths and one scoped observer. */
    fun project(selection: Selection, owner: OwnerInput, root: Path, case: Path, original: JsonObject,
        proposed: JsonObject, recovery: Recovery?, browser: Path, caseView: Path = if (selection.web) Path.of("/case") else case): JsonObject {
        require(selection in listOf(cli, ui))
        val sourceKeys = verifyCase(owner, root, case, selection.key, recovery)
        require(original.keys == setOf(custodyField) && proposed.keys == original.keys + sourceKeys &&
            proposed.getValue(custodyField) == original.getValue(custodyField)) { "Foreign native Bao authority in case context" }
        val custodySha = original.getValue(custodyField).jsonPrimitive.content
        require(hash.matches(custodySha))
        val inputRoot = root.resolve("qualification-native-bao").resolve(selection.key)
        val custodyPath = inputRoot.resolve("caller-custody.result.json")
        require(Files.exists(custodyPath, NOFOLLOW_LINKS)) { "Missing scoped native Bao human caller custody result" }
        val raw = ReleasePrivateFiles.read(custodyPath, 8192)
        require(ReleaseLocks.sha256(raw) == custodySha) { "Native Bao caller custody digest changed" }
        val state = canonical<Custody>(raw)
        require(state.schemaVersion == 2 && state.recipe == NativeBaoPrincipalCandidate.RECIPE && state.generation == owner.generation &&
            state.bundleSha256 == owner.bundleSha256 && state.runtimeFingerprint == owner.runtimeFingerprint &&
            state.phase == owner.phase && state.evidenceKey == selection.key && state.issuer == NativeBaoCandidate.ISSUER &&
            state.clientId == NativeBaoCandidate.HUMAN_CLIENT && state.authMount == NativeBaoCandidate.HUMAN_MOUNT &&
            state.role == NativeBaoPrincipalCandidate.LOGIN_ROLE && state.applicationGroup == NativeBaoPrincipalCandidate.GROUP &&
            listOf(state.applicationGroupId, state.member.subject, state.outsider.subject, state.member.entityId, state.outsider.entityId)
                .all(::canonicalUuid) && state.member.subject != state.outsider.subject && state.member.entityId != state.outsider.entityId &&
            !state.member.username.equals(state.outsider.username, ignoreCase = true) &&
            state.member.passwordSha256 != state.outsider.passwordSha256 && state.member.totpSha256 != state.outsider.totpSha256 &&
            hash.matches(state.observerSha256) && hash.matches(state.browserSha256) && ((state.baoSha256 == null) == selection.web)) { "Wrong native Bao caller scope" }
        val observer = credential(inputRoot.resolve("observer.token"), state.observerSha256)
        fun actor(name: String, caller: Caller) = buildJsonObject {
            require(caller.username.matches(Regex("[A-Za-z0-9_.@-]{1,128}"))) { "Wrong native Bao realm subject" }
            put("username", caller.username); put("subject", caller.subject); put("entityId", caller.entityId)
            for ((key, file, digest) in listOf(Triple("passwordFile", "$name.password", caller.passwordSha256),
                Triple("totpFile", "$name.totp.json", caller.totpSha256))) {
                put(key, credential(inputRoot.resolve(file), digest))
            }
        }
        val member = actor("member", state.member)
        val outsider = actor("outsider", state.outsider)
        val browserPin = if (selection.web) pin(browser, state.browserSha256) else checkedTool(browser, state.browserSha256)
        val baoPin = state.baoSha256?.let { checkedTool(inputRoot.resolve("bao"), it) }
        val restore = recovery?.let { requireKeykeeperOracle(it, selection, state); recoveryBytes(root, owner, it) }
        val bundle = boundBundle(root, owner, recovery)
        val projectFile = metadataProjection(case, caseView)
        return buildJsonObject {
            put("endpoint", buildJsonObject { put("ca", projectFile("ca.pem", owner.ca)); put("leafSha256", owner.leafSha256) })
            put("bundle", projectFile("bundle.json", bundle)); put("member", member); put("outsider", outsider)
            put("principalGroupId", state.applicationGroupId); put("observerToken", observer)
            put("browserTool", browserPin); if (baoPin != null) put("baoTool", baoPin)
            if (restore != null) put("recovery", buildJsonObject {
                restore.forEach { (key, bytes) -> put(key, projectFile("$key.json", bytes)) }
            })
            sourceKeys.forEach { put(it, proposed.getValue(it)) }
        }
    }

    /** Owner-plane projection only. Never enroll, assign, mint, or trust an inline credential. */
    fun projectParity(owner: OwnerInput, root: Path, case: Path, original: JsonObject, proposed: JsonObject,
        recovery: Recovery?, browser: Path): JsonObject {
        val sourceKeys = verifyCase(owner, root, case, parityKey, recovery)
        require(original.keys == setOf(parityCustodyField) && proposed.keys == original.keys + sourceKeys &&
            proposed[parityCustodyField] == original[parityCustodyField]) { "Foreign native Bao parity authority" }
        val inputRoot = root.resolve("qualification-native-bao").resolve(parityKey)
        val raw = ReleasePrivateFiles.read(inputRoot.resolve("parity-custody.result.json"), 8192)
        require(ReleaseLocks.sha256(raw) == original.getValue(parityCustodyField).jsonPrimitive.content)
        val state = canonical<ParityCustody>(raw)
        require(state.schemaVersion == 2 && state.recipe == NativeBaoPrincipalCandidate.RECIPE && state.profile == parityProfile &&
            state.generation == owner.generation && state.bundleSha256 == owner.bundleSha256 &&
            state.runtimeFingerprint == owner.runtimeFingerprint && state.phase == owner.phase &&
            (state.assignmentSha256 == null) == (recovery != null) && hash.matches(state.keycloakLeafSha256) &&
            listOf(state.groupId, state.oidc.subject, state.oidc.entityId, state.jwt.subject, state.jwt.entityId).all(::canonicalUuid) &&
            setOf(state.groupId, state.oidc.entityId, state.jwt.entityId).size == 3 && state.oidc.subject != state.jwt.subject &&
            state.oidc.username.matches(Regex("[A-Za-z0-9_.@-]{1,128}"))) { "Wrong native Bao parity custody" }
        val roleSecrets = listOfNotNull(state.jwt.clientSecretSha256, state.controlSha256, state.observerSha256, state.assignmentSha256)
        require(roleSecrets.toSet().size == roleSecrets.size)
        val restore = recovery?.let {
            val oracle = it.originalOracle
            require(oracle["profile"] == JsonPrimitive(parityProfile) && oracle["groupId"] == JsonPrimitive(state.groupId) &&
                oracle["oidcEntityId"] == JsonPrimitive(state.oidc.entityId) && oracle["jwtEntityId"] == JsonPrimitive(state.jwt.entityId) &&
                oracle["record"]?.jsonPrimitive?.content?.matches(Regex("demos/authorization-[a-f0-9]{24}")) == true &&
                listOf("valueSha256", "actorPolicySha256").all { key -> oracle[key]?.jsonPrimitive?.content?.let(hash::matches) == true })
            recoveryBytes(root, owner, it)
        }
        val bundle = boundBundle(root, owner, recovery)
        val browserPin = checkedTool(browser, state.browserSha256)
        val keycloakCa = ReleasePrivateFiles.read(inputRoot.resolve("keycloak-ca.pem"), 65536)
        require(ReleaseLocks.sha256(keycloakCa) == state.keycloakCaSha256)
        fun protected(name: String, digest: String) = credential(inputRoot.resolve(name), digest)
        val fixture = buildJsonObject {
            put("schemaVersion", 2); put("profile", parityProfile); put("generationId", owner.generation)
            put("bundleSha256", owner.bundleSha256); put("phase", owner.phase); put("groupId", state.groupId)
            put("oidc", buildJsonObject {
                put("subject", state.oidc.subject); put("entityId", state.oidc.entityId); put("username", state.oidc.username)
                put("password", protected("oidc.password", state.oidc.passwordSha256))
                put("totp", protected("oidc.totp.json", state.oidc.totpSha256))
            }); put("jwt", buildJsonObject {
                put("subject", state.jwt.subject); put("entityId", state.jwt.entityId)
                put("clientSecret", protected("jwt.client-secret", state.jwt.clientSecretSha256))
            }); put("control", buildJsonObject { put("clientSecret", protected("control.client-secret", state.controlSha256)) })
            put("observerToken", protected("observer.token", state.observerSha256))
            state.assignmentSha256?.let { put("assignmentToken", protected("assignment.token", it)) }
            put("identityEndpoint", buildJsonObject {
                put("ca", pin(inputRoot.resolve("keycloak-ca.pem"), state.keycloakCaSha256)); put("leafSha256", state.keycloakLeafSha256)
            })
        }
        val projectFile = metadataProjection(case, case)
        return buildJsonObject {
            put("endpoint", buildJsonObject { put("ca", projectFile("ca.pem", owner.ca)); put("leafSha256", owner.leafSha256) })
            put("bundle", projectFile("bundle.json", bundle)); put("browserTool", browserPin)
            put("fixture", projectFile("principal-fixture.json", fixture.toString().encodeToByteArray()))
            if (restore != null) put("recovery", buildJsonObject {
                restore.forEach { (key, bytes) -> put(key, projectFile("$key.json", bytes)) }
            })
            sourceKeys.forEach { put(it, proposed.getValue(it)) }
        }
    }

    private fun verifyCase(owner: OwnerInput, root: Path, case: Path, key: String, recovery: Recovery?): Set<String> {
        require(generationId.matches(owner.generation) && root.fileName.toString() == owner.generation &&
            case.fileName.toString() == key && hash.matches(owner.bundleSha256) && hash.matches(owner.runtimeFingerprint) &&
            hash.matches(owner.leafSha256) && owner.ca.isNotEmpty() && owner.phase in setOf("INSTALL", "RESTORE") &&
            (recovery != null) == (owner.phase == "RESTORE"))
        return if (recovery == null) emptySet() else setOf("sourceInvocation", "sourceObservation")
    }

    private fun boundBundle(root: Path, owner: OwnerInput, recovery: Recovery?): ByteArray {
        val bundle = ReleasePrivateFiles.read(root.resolve("bundle.json"), 4194304)
        val bound = json.parseToJsonElement(bundle.decodeToString(throwOnInvalidSequence = true)).jsonObject
        val member = bound.getValue("members").jsonArray.single { it.jsonObject["spec"]?.jsonObject?.get("name") ==
            JsonPrimitive("${owner.generation}-v2") }.jsonObject
        val binding = member.getValue("spec").jsonObject.getValue("fragmentBinding").jsonObject
        require(ReleaseLocks.sha256(bundle) == owner.bundleSha256 &&
            bound.getValue("request").jsonObject["id"] == JsonPrimitive(owner.generation) &&
            member["runtimeFingerprint"] == JsonPrimitive(owner.runtimeFingerprint) &&
            binding["recipe"] == JsonPrimitive(NativeBaoPrincipalCandidate.RECIPE) &&
            binding["phase"] == JsonPrimitive(owner.phase) && bound["recoverySourceArchiveSha256"] in listOf(null, JsonNull) &&
            bound["recoverySourceKopia"].let { if (recovery == null) it in listOf(null, JsonNull)
                else it == json.encodeToJsonElement(KopiaSnapshotReceipt.serializer(), recovery.snapshot) })
        return bundle
    }

    private fun credential(path: Path, digest: String): JsonObject {
        val secret = ReleasePrivateFiles.read(path, 8192)
        try { require(hash.matches(digest) && ReleaseLocks.sha256(secret) == digest) { "Native Bao protected input changed" } }
        finally { secret.fill(0) }
        return pin(path, digest)
    }

    private fun metadataProjection(case: Path, caseView: Path): (String, ByteArray) -> JsonObject {
        ReleasePrivateFiles.directory(case)
        val directory = case.resolve("native-bao-inputs")
        Files.createDirectory(directory, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        ReleasePrivateFiles.sync(case)
        return { name, bytes ->
            ReleasePrivateFiles.save(directory.resolve(name), bytes)
            pin(caseView.resolve("native-bao-inputs/$name"), ReleaseLocks.sha256(bytes))
        }
    }
}

package net.datamancy.platform

import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Path
import java.security.SecureRandom
import java.time.Duration
import java.util.HexFormat
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** Non-secret owner observations. RESTORE links the unchanged original proof and the exact
 * independently imported Raft volume; its boot/progress/root-denial observations are its own. */
@Serializable internal data class BaoInfraTarget(val generation: String, val bundleSha256: String,
    val member: String, val runtimeFingerprint: String, val cid: String, val startSha256: String,
    val webIPv4: String, val caSha256: String, val leafSha256: String)
@Serializable internal data class BaoInfraRecovery(val originalProofSha256: String,
    val originalIssuerSha256: String, val snapshotSha256: String, val raftArchiveSha256: String,
    val raftImportResultSha256: String, val agePlanSha256: String, val ageResultSha256: String)
@Serializable internal data class BaoInfraProof(val schemaVersion: Int = 1,
    val target: BaoInfraTarget, val phase: String, val bootInitialized: Boolean, val bootSealed: Boolean,
    val threshold: Int, val shares: Int, val sealedProgress: List<Int>, val clusterId: String,
    val originalInitSha256: String, val scopedTokenSha256: String, val scopedAccessorSha256: String,
    val rootAccessorSha256: String, val rootRevokeStatus: Int?, val rootLookupDeniedStatus: Int,
    val valueSha256: String, val version: Int, val recovery: BaoInfraRecovery?)

internal object GenerationBaoInfrastructure {
    const val RECIPE = "private-native-bao-v1"
    const val POLICY = "p0v3-bao-infra"
    const val MOUNT = "p0-infra"
    const val ENTRY = "$MOUNT/data/original"
    const val DENIED = "sys/mounts"
    const val ORIGIN = "https://bao:8200"
    private const val PERIOD_SECONDS = 86400
    val json = Json { encodeDefaults = true; ignoreUnknownKeys = false }
    private val sha = Regex("[a-f0-9]{64}")
    private val generation = Regex("q-[a-f0-9]{12}")
    private val identifier = Regex("[A-Za-z0-9._~+/-]{1,4096}")
    private val cluster = Regex("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
    // Infrastructure custody only: neither an application mount nor an application principal ACL.
    private val policySource = """path "$ENTRY" { capabilities = ["read"] }
path "auth/token/lookup-self" { capabilities = ["read"] }
"""

    fun supportedScope(scope: String) = scope in setOf(RECIPE,NativeBaoPrincipalCandidate.RECIPE)

    fun requireMember(pin: GenerationPin, phase: String, recipe: String = RECIPE) {
        val process = pin.spec.processes.single { it.id == "bao" }
        require(supportedScope(recipe) && pin.spec.fragmentBinding?.recipe == recipe && pin.spec.fragmentBinding.phase == phase &&
            pin.spec.executionBackend == RuntimeExecutionBackend.QUADLET_V2 &&
            pin.spec.store == RuntimeStore.CANONICAL_V2 &&
            pin.spec.processes.none { it.id in setOf("keeper", "keeper-trust-init") } &&
            !process.oneShot && process.entrypoint == "/usr/bin/bao" &&
            process.command == listOf("server", "-config=/run/secrets/bao.hcl") &&
            process.volumes.single { it.target == "/bao/data" }.volume in pin.spec.volumes.map { it.id }) {
            "Bao infrastructure requires the selected ordinary Raft daemon, not legacy, dev or bootstrap mode"
        }
        if (recipe == NativeBaoPrincipalCandidate.RECIPE) {
            CanonicalSharedYamlGraph.principalBaoManifest(requireNotNull(pin.spec.fragmentBinding))
            require(pin.spec.processes.single { it.id == "keycloak" }.let { !it.oneShot && "identity-web" in it.networks } &&
                "identity-web" in process.networks)
        }
    }

    fun proofPath(root: Path, id: String) = root.resolve("bao-custody/$id-bao-infrastructure.result.json")
    fun target(pin: GenerationPin, id: String, bundleSha: String, start: QuadletMemberStart,
        startBytes: ByteArray, ip: String, caSha: String, leafSha: String): BaoInfraTarget {
        require(start.schemaVersion == 1 && start.member == pin.spec.name && start.process == "bao" &&
            start.bundleSha256 == bundleSha && start.status.id == "bao" && start.status.state == "running" &&
            start.status.exitCode == null && sha.matches(start.installedAuditSha256))
        return BaoInfraTarget(id,bundleSha,pin.spec.name,pin.runtimeFingerprint,start.containerId,
            ReleaseLocks.sha256(startBytes),ip,caSha,leafSha).also(::validateTarget)
    }
    private fun validateTarget(target: BaoInfraTarget) {
        require(generation.matches(target.generation) && target.member == "${target.generation}-v2" &&
            listOf(target.bundleSha256,target.runtimeFingerprint,target.cid,target.startSha256,
                target.caSha256,target.leafSha256).all(sha::matches))
        require(target.webIPv4.matches(Regex("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")) &&
            java.net.InetAddress.getByName(target.webIPv4).let { it.hostAddress == target.webIPv4 && it.isSiteLocalAddress })
    }
    fun validate(proof: BaoInfraProof, expected: BaoInfraTarget, original: BaoInfraProof? = null) {
        validateTarget(expected)
        require(proof.schemaVersion == 1 && proof.target == expected && proof.bootSealed &&
            proof.threshold == 2 && proof.shares == 3 && proof.sealedProgress == listOf(1) &&
            cluster.matches(proof.clusterId) && proof.rootLookupDeniedStatus == 403 && proof.version == 1 &&
            listOf(proof.originalInitSha256,proof.scopedTokenSha256,proof.scopedAccessorSha256,
                proof.rootAccessorSha256,proof.valueSha256).all(sha::matches) &&
            proof.scopedAccessorSha256 != proof.rootAccessorSha256)
        if (original == null) {
            require(proof.phase == "INSTALL" && !proof.bootInitialized && proof.rootRevokeStatus == 204 && proof.recovery == null)
        } else {
            val source = original.target
            val recovery = requireNotNull(proof.recovery)
            validate(original, source)
            require(proof.phase == "RESTORE" && proof.bootInitialized && proof.rootRevokeStatus == null &&
                expected.generation != source.generation && expected.bundleSha256 != source.bundleSha256 &&
                expected.cid != source.cid && expected.webIPv4 != source.webIPv4 && expected.member != source.member &&
                listOf(recovery.originalProofSha256,recovery.originalIssuerSha256,recovery.snapshotSha256,
                    recovery.raftArchiveSha256,recovery.raftImportResultSha256,recovery.agePlanSha256,
                    recovery.ageResultSha256).all(sha::matches) &&
                recovery.originalProofSha256 == ReleaseLocks.sha256(json.encodeToString(original).encodeToByteArray()) &&
                proof.clusterId == original.clusterId && proof.originalInitSha256 == original.originalInitSha256 &&
                proof.scopedTokenSha256 == original.scopedTokenSha256 && proof.scopedAccessorSha256 == original.scopedAccessorSha256 &&
                proof.rootAccessorSha256 == original.rootAccessorSha256 && proof.valueSha256 == original.valueSha256)
        }
    }

    /** CASE_PREPARE entry for the retained generation owner only, after source/predecessor admission.
     * Copy fixed non-secret proof slots. The exact owner-local scoped reader is pinned, never copied. */
    fun projectCase(bundle: GenerationBundle, expected: String, case: Path, original: JsonObject,
        proposed: JsonObject, restored: RestoredOwnerScope?): JsonObject {
        val id = bundle.request.id
        val root = GenerationRuntime.BASE.resolve(id)
        val pin = bundle.members.single()
        require(case.fileName.toString() == "openbao--workflow--headless--native" &&
            original == buildJsonObject { put("recipe", RECIPE) } &&
            proposed.keys == original.keys + (if (restored == null) emptySet() else setOf("sourceInvocation","sourceObservation")) &&
            proposed["recipe"] == original["recipe"])
        val (proof, source, issuer) = if (restored == null) {
            val native = GenerationFreshBaoStage.verifyNative(bundle,expected)
            require(native.scope == RECIPE)
            GenerationFreshBaoStage.verifyInfrastructureExport(bundle,native)
            val observed = json.decodeFromString<BaoInfraProof>(ReleasePrivateFiles.read(proofPath(root,id),8192).decodeToString())
            Triple(observed,null,native)
        } else {
            require(restored.target == ReleaseGeneration(id,expected) && restored.targetPin == pin &&
                restored.source == requireNotNull(bundle.recoverySourceKopia).let { ReleaseGeneration(it.generation,it.bundleSha256) } &&
                restored.quiescence.sha256.matches(sha) && restored.readiness.sha256.matches(sha))
            val result = GenerationBaoColdRestore.verifyInfrastructure(bundle,expected)
            val sourcePin = requireNotNull(bundle.request.recoveredBaoOriginal)
            val raw = ReleasePrivateFiles.read(Path.of(sourcePin.path),8192)
            require(ReleaseLocks.sha256(raw) == sourcePin.sha256)
            Triple(result.first,result.second,json.decodeFromString<GenerationFreshBaoNativeResult>(raw.decodeToString()))
        }
        val ca = ReleasePrivateFiles.read(PrivateDeployment.BASE.resolve(pin.spec.name).resolve("bao-ca.pem"),65536)
        val leaf = ReleasePrivateFiles.read(PrivateDeployment.BASE.resolve(pin.spec.name).resolve("bao-web.pem"),65536)
        val cert = java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(leaf.inputStream())
        require(ReleaseLocks.sha256(ca) == proof.target.caSha256 &&
            ReleaseLocks.sha256(leaf) == pin.inputHashes.getValue("bao-web.pem") &&
            ReleaseLocks.sha256(cert.encoded) == proof.target.leafSha256 &&
            GenerationFreshBaoStage.address(pin,proof.target.cid) == proof.target.webIPv4 &&
            issuer.derivedKeykeeperToken.sha256 == proof.scopedTokenSha256)
        ReleasePrivateFiles.directory(case)
        val proofs = case.resolve("openbao-inputs")
        java.nio.file.Files.createDirectory(proofs,java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
            java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")))
        ReleasePrivateFiles.sync(case)
        fun project(file: String, bytes: ByteArray): JsonObject = proofs.resolve(file).let { path ->
            ReleasePrivateFiles.save(path,bytes)
            json.encodeToJsonElement(ActivationInput(path.toString(),ReleaseLocks.sha256(bytes))).jsonObject
        }
        return buildJsonObject {
            put("recipe",RECIPE)
            put("target",json.encodeToJsonElement(proof.target)); put("proof",project("proof.json",json.encodeToString(proof).encodeToByteArray()))
            put("ca",project("ca.pem",ca)); put("scopedToken",json.encodeToJsonElement(issuer.derivedKeykeeperToken))
            if (restored != null) {
                put("originalProof",project("original-proof.json",json.encodeToString(requireNotNull(source)).encodeToByteArray()))
                put("quiescenceSha256",restored.quiescence.sha256); put("readinessSha256",restored.readiness.sha256)
                put("sourceInvocation",proposed.getValue("sourceInvocation")); put("sourceObservation",proposed.getValue("sourceObservation"))
            }
        }
    }

    internal fun interface Exchange {
        fun call(method: String, path: String, payload: JsonObject?, token: String?): Reply
    }
    internal class Reply(val status: Int, val body: ByteArray) {
        override fun toString() = "Bao HTTP $status"
        fun objectBody(): JsonObject = try { json.parseToJsonElement(body.decodeToString(throwOnInvalidSequence = true)).jsonObject }
            catch (_: Exception) { error("Malformed Bao native response") }
    }
    fun transport(client: HttpClient): Exchange = Exchange { method, path, payload, token ->
        require(path.matches(Regex("[a-z0-9/_-]{1,120}")))
        val req = HttpRequest.newBuilder(URI.create("$ORIGIN/v1/$path")).timeout(Duration.ofSeconds(12))
            .header("Accept", "application/json")
        if (token != null) req.header("X-Vault-Token", token)
        if (payload != null) req.header("Content-Type", "application/json")
        val reply = client.send(req.method(method, if (payload == null) HttpRequest.BodyPublishers.noBody()
            else HttpRequest.BodyPublishers.ofString(payload.toString())).build(), HttpResponse.BodyHandlers.ofInputStream())
        val body = reply.body().use { it.readNBytes(65537) } // bounded; parent also supervises the entire child
        require(body.size <= 65536) { "Oversized Bao native response" }
        Reply(reply.statusCode(),body)
    }

    private fun Exchange.get(path: String, token: String? = null) = call("GET", path, null, token).let {
        require(it.status == 200) { "Bao readback refused" }; it.objectBody()
    }
    private fun JsonObject.data() = getValue("data").jsonObject
    private fun JsonObject.flag(key: String) = getValue(key).jsonPrimitive.let { require(!it.isString); it.boolean }
    private fun JsonObject.number(key: String) = getValue(key).jsonPrimitive.let { require(!it.isString); it.int }
    private fun JsonObject.secret(key: String) = getValue(key).jsonPrimitive.content.also { require(identifier.matches(it)) }
    private fun JsonObject.strings(key: String) = getValue(key).jsonArray.map { it.jsonPrimitive.content }
    private fun hash(text: String) = ReleaseLocks.sha256(text.encodeToByteArray())
    private fun Exchange.sealedBoot(restored: Boolean) {
        require(get("sys/init").flag("initialized") == restored)
        get("sys/seal-status").also {
            require(it.flag("initialized") == restored && it.flag("sealed") && it.number("progress") == 0 &&
                it["type"]?.jsonPrimitive?.content == "shamir" && it["storage_type"]?.jsonPrimitive?.content == "raft")
            if (restored) require(it.number("t") == 2 && it.number("n") == 3)
        }
    }
    private fun Exchange.state(expectedCluster: String? = null): String = get("sys/seal-status").let {
        require(it.flag("initialized") && !it.flag("sealed") && it.number("t") == 2 && it.number("n") == 3 &&
            it.number("progress") == 0 && it["type"]?.jsonPrimitive?.content == "shamir" &&
            it["storage_type"]?.jsonPrimitive?.content == "raft")
        it.getValue("cluster_id").jsonPrimitive.content.also { id ->
            require(cluster.matches(id) && (expectedCluster == null || id == expectedCluster))
        }
    }
    private fun Exchange.unseal(original: JsonObject, mark: (String) -> Unit): List<Int> {
        val keys = original.strings("keys_base64")
        require(keys.size == 3 && keys.toSet().size == 3 && keys.all { it.matches(Regex("[A-Za-z0-9+/=]{16,1024}")) })
        mark("threshold-unseal") // one durable attempt; never expose or journal individual shares
        val first = call("PUT", "sys/unseal", buildJsonObject { put("key", keys[0]) }, null)
        require(first.status == 200)
        val s = first.objectBody()
        val progress = s.number("progress")
        require(s.flag("sealed") && s.number("t") == 2 && s.number("n") == 3 && progress == 1)
        val second = call("PUT", "sys/unseal", buildJsonObject { put("key", keys[1]) }, null)
        require(second.status == 200 && !second.objectBody().flag("sealed"))
        return listOf(progress)
    }
    private fun Exchange.readOriginal(token: String, valueSha: String): String {
        val tokenInfo = get("auth/token/lookup-self", token).data()
        require(tokenInfo.secret("id") == token && tokenInfo.strings("policies") == listOf(POLICY) &&
            tokenInfo.getValue("type") == JsonPrimitive("service") && tokenInfo.flag("orphan") &&
            !tokenInfo.flag("renewable") && tokenInfo.number("ttl") in 1..PERIOD_SECONDS)
        require(call("GET", DENIED, null, token).status == 403)
        val value = get(ENTRY, token).data()
        require(value.getValue("metadata").jsonObject.number("version") == 1 &&
            hash(value.data().secret("value")) == valueSha)
        return hash(tokenInfo.secret("accessor"))
    }

    /** All writes belong to the first ordinary boot and stop on the first unacknowledged effect.
     * The owner keeps exact original init bytes private for existing local-age custody. */
    fun install(target: BaoInfraTarget, api: Exchange, mark: (String) -> Unit,
        saveInit: (ByteArray) -> Unit, saveScope: (ByteArray) -> Unit,
        principalSetup: GenerationBaoPrincipalSetup.Prepared? = null,
        savePrincipalSetup: ((BaoPrincipalSetupResult) -> Unit)? = null): BaoInfraProof = redacted {
        validateTarget(target)
        require((principalSetup == null) == (savePrincipalSetup == null) &&
            (principalSetup == null || principalSetup.review.generation == target.generation))
        api.sealedBoot(false)
        mark("initialize")
        val initReply = api.call("PUT", "sys/init", buildJsonObject { put("secret_shares", 3); put("secret_threshold", 2) }, null)
        require(initReply.status == 200)
        val initHash = ReleaseLocks.sha256(initReply.body)
        val original = try {
            saveInit(initReply.body) // preserve exact successful native bytes before interpretation
            initReply.objectBody()
        } finally { initReply.body.fill(0) }
        api.sealedBoot(true) // freshly initialized is still sealed with the exact 2-of-3 declaration
        val progress = api.unseal(original, mark)
        val clusterId = api.state()
        val root = original.secret("root_token")
        val rootInfo = api.get("auth/token/lookup-self", root).data()
        require(rootInfo.secret("id") == root && rootInfo.strings("policies") == listOf("root"))
        val rootAccessor = hash(rootInfo.secret("accessor"))
        fun config(slot: String, path: String, payload: JsonObject) {
            mark(slot)
            require(api.call("POST", path, payload, root).status in setOf(200,204))
        }
        config("mount", "sys/mounts/$MOUNT", buildJsonObject {
            put("type", "kv"); put("options", buildJsonObject { put("version", "2") })
        })
        val mount = api.get("sys/mounts/$MOUNT", root).data()
        require(mount.getValue("type") == JsonPrimitive("kv") &&
            mount.getValue("options").jsonObject.getValue("version") == JsonPrimitive("2"))
        config("cas-config", "$MOUNT/config", buildJsonObject { put("cas_required", true) })
        require(api.get("$MOUNT/config", root).data().flag("cas_required"))
        config("policy", "sys/policies/acl/$POLICY", buildJsonObject { put("policy", policySource) })
        require(api.get("sys/policies/acl/$POLICY", root).data().getValue("policy") == JsonPrimitive(policySource))
        mark("scoped-lease")
        val scoped = api.call("POST", "auth/token/create-orphan", buildJsonObject {
            put("policies", buildJsonArray { add(POLICY) }); put("no_default_policy", true)
            put("type", "service"); put("ttl", "24h"); put("explicit_max_ttl", "24h"); put("renewable", false)
        }, root)
        require(scoped.status == 200)
        val token = scoped.objectBody().getValue("auth").jsonObject.secret("client_token")
        require(token != root && token.length >= 16)
        val raw = "$token\n".encodeToByteArray()
        val tokenSha = ReleaseLocks.sha256(raw)
        try { saveScope(raw) } finally { raw.fill(0); scoped.body.fill(0) }
        val value = HexFormat.of().formatHex(ByteArray(32).also { SecureRandom().nextBytes(it) })
        val valueSha = hash(value)
        mark("original-kv-cas-zero")
        require(api.call("POST", ENTRY, buildJsonObject {
            put("options", buildJsonObject { put("cas", 0) }); put("data", buildJsonObject { put("value", value) })
        }, root).status == 200)
        val scopedAccessor = api.readOriginal(token, valueSha)
        if (principalSetup != null) {
            val originalSetup = GenerationBaoPrincipalSetup.apply(target,principalSetup,api,root,mark)
            requireNotNull(savePrincipalSetup).invoke(originalSetup) // durable verified setup before retirement intent
        }
        mark("retire-root")
        val revoked = api.call("POST", "auth/token/revoke-self", null, root).status
        require(revoked == 204 && api.call("GET", "auth/token/lookup-self", null, root).status == 403)
        require(api.readOriginal(token, valueSha) == scopedAccessor && api.state(clusterId) == clusterId)
        BaoInfraProof(target = target, phase = "INSTALL", bootInitialized = false, bootSealed = true,
            threshold = 2, shares = 3, sealedProgress = progress, clusterId = clusterId, originalInitSha256 = initHash,
            scopedTokenSha256 = tokenSha, scopedAccessorSha256 = scopedAccessor, rootAccessorSha256 = rootAccessor,
            rootRevokeStatus = revoked, rootLookupDeniedStatus = 403, valueSha256 = valueSha, version = 1,
            recovery = null).also { validate(it, target) }
    }

    /** No initializer, credential issuance, bootstrap or sentinel write is reachable here. */
    fun restore(target: BaoInfraTarget, api: Exchange, source: BaoInfraProof, recovery: BaoInfraRecovery,
        mark: (String) -> Unit, decrypt: () -> ByteArray, scope: () -> ByteArray): BaoInfraProof = redacted {
        val expectedProof = source.copy(target = target, phase = "RESTORE", bootInitialized = true,
            rootRevokeStatus = null, recovery = recovery)
        validate(expectedProof, target, source) // before even GET /sys/init
        api.sealedBoot(true)
        val original = decrypt().let { bytes ->
            try {
                require(ReleaseLocks.sha256(bytes) == source.originalInitSha256)
                Reply(200, bytes).objectBody()
            } finally { bytes.fill(0) }
        }
        val root = original.secret("root_token")
        val token = scope().let { bytes ->
            try {
                require(ReleaseLocks.sha256(bytes) == source.scopedTokenSha256)
                bytes.decodeToString(throwOnInvalidSequence = true).trimEnd('\n').also {
                    require(identifier.matches(it) && it != root && it.length >= 16)
                }
            } finally { bytes.fill(0) }
        }
        val progress = api.unseal(original, mark)
        require(api.state(source.clusterId) == source.clusterId &&
            api.call("GET", "auth/token/lookup-self", null, root).status == 403 &&
            api.readOriginal(token,source.valueSha256) == source.scopedAccessorSha256)
        expectedProof.copy(sealedProgress = progress).also { validate(it, target, source) }
    }

    private inline fun <T> redacted(block: () -> T): T = try { block() } catch (error: Exception) {
        if (error is InterruptedException) Thread.currentThread().interrupt()
        // Never include parser excerpts, request exceptions, token/share bodies, or values in diagnostics.
        error("Native Bao infrastructure refused; retain original attempt and do not replay")
    }
}

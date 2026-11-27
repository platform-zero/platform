package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.TimeUnit
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Process-isolated Pi 1.4.0 native provider, never a generic OAuth bearer proxy.
 * One in-flight model request per broker, no retry after an uncertain native effect.
 * Child stderr is discarded and its stdout contains only a bounded model response.
 */
internal class ManagedPiSubscriptionBridge(private val generation: String, private val laneId: String,
    private val portable: PortableInstallContext? = null) {
    private val lock = java.util.concurrent.Semaphore(1)
    private val script = Path.of("/home/gerald/.local/share/p0-v3-subscription/openai-only/pi_subscription_broker_v3.mjs")
    private val auth = Path.of("/home/gerald/.local/share/p0-v3-subscription/openai-only/auth.json")
    fun execute(request: ByteArray, authorized: () -> Boolean): ByteArray {
        require(generation.matches(Regex("q-[a-f0-9]{12}")) &&
            laneId.matches(Regex("[a-f0-9-]{36}")) && request.size in 2..1048576 && authorized())
        require(lock.tryAcquire()) { "Managed subscription model request already in flight" }
        try {
            require(authorized())
            val selected = portable
            if (selected != null) {
                require(generation == selected.generation && !selected.detachedFixture)
                val inputs = PortableReleaseInputs.open(selected)
                val module = inputs.piRuntime()
                val node = PortableReleaseInputProducer.hostArtifact(selected, "node")
                return ManagedPiSubscriptionCustody.withWorkingAuth(selected) { working, models ->
                    val source = ManagedPiSubscriptionCustody.portableScript(Path.of(module.path), working, models)
                    executeProcess(ProcessBuilder(node.path, "--input-type=module", "-e", source,
                        "pi_subscription_broker_v3.mjs"), working.parent, request, authorized)
                }
            }
            val root=script.parent
            ReleasePrivateFiles.directory(root)
            val expected=ManagedPiSubscriptionCustody.scriptSha256()
            require(ReleaseLocks.sha256(ReleasePrivateFiles.read(script,65536))==expected)
            val authBytes=ReleasePrivateFiles.read(auth,65536)
            try {
                val record=Json.parseToJsonElement(authBytes.decodeToString(throwOnInvalidSequence=true)).jsonObject
                require(record.keys==setOf("openai") && record.getValue("openai").jsonObject["type"]?.jsonPrimitive?.content=="oauth")
            } finally { authBytes.fill(0) }
            val node=Path.of("/opt/node-v24.21.0/bin/node")
            require(Files.isRegularFile(node,NOFOLLOW_LINKS) &&
                RecoveryCapsule.fileHash(node)=="7fde7b8afa198da66257f42ee2001d874c7355631e6d1579a5fb5ef1f246df4c")
            val pi=Path.of("/home/gerald/.local/share/pi/lib/node_modules/@earendil-works/pi-coding-agent")
            require(RecoveryCapsule.fileHash(pi.resolve("package.json"))=="df6883685382d6a914e5797232744c26579fe7db5576ea0e9c859d018ca2d54e" &&
                RecoveryCapsule.fileHash(pi.resolve("dist/core/model-runtime.js"))=="44d8017928eff6721d5a56b4e71f98bcafb124f5aa6e7d3f016491e11fcf6461" &&
                RecoveryCapsule.fileHash(pi.resolve("node_modules/@earendil-works/pi-ai/dist/api/openai-responses.js"))=="002f15414b7c7b62a32610a8a915bdf1a01eed930b8b45d7691e8a5c475fa9b5" &&
                RecoveryCapsule.fileHash(pi.resolve("node_modules/@earendil-works/pi-ai/dist/api/openai-responses-shared.js"))=="eed025a4821b1e017dd024b930caf8fa11c7fe053a81efe11bd7d846fdc641d3")
            return executeProcess(ProcessBuilder(node.toString(),script.toString()),root,request,authorized)
        } finally { lock.release() }
    }

    private fun executeProcess(builder: ProcessBuilder, root: Path, request: ByteArray, authorized: () -> Boolean): ByteArray {
        val process=builder.redirectError(ProcessBuilder.Redirect.DISCARD)
            .apply { environment().clear(); environment().putAll(mapOf("PATH" to "/usr/bin:/bin", "HOME" to root.toString(), "LANG" to "C")) }
            .start()
        try {
                process.outputStream.use { it.write(request) }
                val output=ByteArrayOutputStream()
                val buffer=ByteArray(16384)
                val deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(90)
                val reader=java.util.concurrent.Executors.newSingleThreadExecutor { runnable ->
                    Thread(runnable,"pi-subscription-output").apply { isDaemon=true }
                }
                try {
                    val pending=reader.submit {
                        process.inputStream.use { input ->
                            while (true) {
                                val count=input.read(buffer)
                                if (count<0) break
                                require(output.size()+count<=4194304)
                                output.write(buffer,0,count)
                            }
                        }
                    }
                    while (!pending.isDone) {
                        require(authorized() && System.nanoTime()<deadline) { "Managed grant revoked or model deadline" }
                        try { pending.get(250,TimeUnit.MILLISECONDS) }
                        catch (_: java.util.concurrent.TimeoutException) { /* cancellation and revocation poll */ }
                    }
                    pending.get()
                } finally { reader.shutdownNow() }
                require(process.waitFor(1,TimeUnit.SECONDS) && process.exitValue()==0 && authorized())
                val bytes=output.toByteArray()
                val response=Json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence=true)).jsonObject
                require(response["model"]?.jsonPrimitive?.content=="gpt-6-sol" &&
                    response["status"]?.jsonPrimitive?.content=="completed" && bytes.size in 2..4194304)
                return bytes
        } finally { if(process.isAlive) { process.destroyForcibly();process.waitFor(5,TimeUnit.SECONDS) } }
    }
}

/** A separate owner enrollment, not a portable release asset. No code in the
 * source issuer may write this receipt, copy a historical receipt, or enroll OAuth. */
@Serializable internal data class PortablePiOAuthReceipt(
    val schemaVersion: Int,
    val siteId: String,
    val sitePolicySha256: String,
    val releaseManifestSha256: String,
    val ownerUid: Long,
    val ownerGid: Long,
    val mode: String,
    val provider: String,
    val localCustodyOnly: Boolean,
    val authSha256: String
)

/** Curate exactly one provider, never mount the main host Pi auth into Worklane.
 * This is owner-local custody, not a sealed credential or an offline recovery key.
 */
internal object ManagedPiSubscriptionCustody {
    private val root=Path.of("/home/gerald/.local/share/p0-v3-subscription/openai-only")
    private val source=Path.of("/home/gerald/.pi/agent/auth.json")
    private val resource="/runtime/pi_subscription_broker.mjs"
    fun scriptSha256():String = ReleaseLocks.sha256(requireNotNull(javaClass.getResourceAsStream(resource)).use { it.readBytes() })
    internal fun portableReceiptPath(context: PortableInstallContext): Path =
        context.custodyRoot.resolve("pi-subscription/script-v3.result.json")

    internal fun verifyPortableReceipt(context: PortableInstallContext, raw: ByteArray): PortablePiOAuthReceipt {
        val json = PortableInstallContract.json
        val record = json.decodeFromString<PortablePiOAuthReceipt>(raw.decodeToString(throwOnInvalidSequence = true))
        require(PortableInstallContract.canonical(json.encodeToJsonElement(PortablePiOAuthReceipt.serializer(), record))
            .contentEquals(raw) && record.schemaVersion == 1 && record.siteId == context.policy.siteId &&
            record.sitePolicySha256 == context.bootstrap.sitePolicySha256 &&
            record.releaseManifestSha256 == context.bootstrap.releaseManifestSha256 &&
            record.ownerUid == context.bootstrap.ownerUid && record.ownerGid == context.bootstrap.ownerGid &&
            record.mode == OWNER_LOCAL_OAUTH_MODE && record.provider == "openai" && record.localCustodyOnly &&
            PortableInstallContract.digest.matches(record.authSha256)) { "Foreign owner-local Pi OAuth receipt" }
        return record
    }

    private fun providerOnly(bytes: ByteArray): Boolean = runCatching {
        val providers = Json.parseToJsonElement(bytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
        val provider = providers.getValue("openai").jsonObject
        providers.keys == setOf("openai") && provider["type"] == JsonPrimitive("oauth") &&
            listOf("access", "refresh").all { field ->
                (provider[field] as? JsonPrimitive)?.let { it.isString && it.content.isNotBlank() } == true
            }
    }.getOrDefault(false)

    /** Explicit owner import of reviewed provider-only bytes; neither logs in nor tests
     * the remote provider. This is the only portable original custody producer. */
    fun importPortable(context: PortableInstallContext, reviewed: ActivationInput): ActivationInput {
        require(!context.detachedFixture && PortableInstallContract.digest.matches(reviewed.sha256))
        PortableHostRuntime.from(context).requireOwner()
        val source = PortableHostRuntime.cleanPath(reviewed.path)
        val root = portableReceiptPath(context).parent
        require(listOf(context.releaseRoot, context.dataRoot, context.runRoot, Path.of("/etc"), Path.of("/proc"),
            Path.of("/sys"), Path.of("/dev")).none(source::startsWith)) { "Need independently reviewed provider-only owner input" }
        val data = ReleasePrivateFiles.read(source,65536)
        try {
            require(ReleaseLocks.sha256(data) == reviewed.sha256 && providerOnly(data)) { "Reviewed input is not exact provider-only OAuth custody" }
            return ReleasePrivateFiles.locked(context.custodyRoot) {
                require(Files.notExists(root, NOFOLLOW_LINKS)) { "Portable OAuth custody already reserved; no replay or replacement" }
                Files.createDirectory(root,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
                ReleasePrivateFiles.sync(context.custodyRoot)
                val json = PortableInstallContract.json
                val record = PortablePiOAuthReceipt(1, context.policy.siteId, context.bootstrap.sitePolicySha256,
                    context.bootstrap.releaseManifestSha256, context.bootstrap.ownerUid, context.bootstrap.ownerGid,
                    OWNER_LOCAL_OAUTH_MODE, "openai", true, reviewed.sha256)
                val raw = PortableInstallContract.canonical(json.encodeToJsonElement(PortablePiOAuthReceipt.serializer(), record))
                ReleasePrivateFiles.save(root.resolve("issue.intent.json"),raw)
                ReleasePrivateFiles.save(root.resolve("auth.json"),data)
                ReleasePrivateFiles.save(portableReceiptPath(context),raw)
                verifyPortable(context)
            }
        } finally { data.fill(0) }
    }

    /** Read only positively selected, original site-local custody. No bearer is
     * returned or placed in a source record. Refresh/adoption requires a separate adapter. */
    fun verifyPortable(context: PortableInstallContext): ActivationInput {
        require(!context.detachedFixture) { "Detached projection is not Pi OAuth enrollment" }
        val caller = UnixSystem()
        require(caller.uid == context.bootstrap.ownerUid && caller.gid == context.bootstrap.ownerGid) {
            "Wrong selected Pi OAuth custody owner"
        }
        val receipt = portableReceiptPath(context)
        fun selected(path: Path) {
            require(Files.readAttributes(path, "unix:gid,mode", NOFOLLOW_LINKS).let {
                (it.getValue("gid") as Number).toLong() == context.bootstrap.ownerGid &&
                    (it.getValue("mode") as Number).toInt() and 0xE00 == 0
            }) { "Unsafe selected Pi OAuth custody group or mode" }
        }
        require(Files.exists(receipt, NOFOLLOW_LINKS)) { "Missing original selected portable Pi OAuth receipt" }
        for (dir in listOf(context.custodyRoot, receipt.parent)) {
            ReleasePrivateFiles.directory(dir)
            selected(dir)
        }
        selected(receipt)
        val raw = ReleasePrivateFiles.read(receipt, 8192)
        val record = verifyPortableReceipt(context, raw)
        require(ReleasePrivateFiles.read(receipt.parent.resolve("issue.intent.json"),8192).contentEquals(raw)) {
            "Portable Pi OAuth original receipt lacks matching owner import intent"
        }
        val auth = receipt.parent.resolve("auth.json")
        require(Files.exists(auth, NOFOLLOW_LINKS)) { "Missing selected provider-only owner OAuth credential" }
        selected(auth)
        val bytes = ReleasePrivateFiles.read(auth, 65536)
        try {
            require(ReleaseLocks.sha256(bytes) == record.authSha256 && providerOnly(bytes)) { "Selected provider-only OAuth custody differs from its original receipt" }
        } finally { bytes.fill(0) }
        return ActivationInput(receipt.toString(), ReleaseLocks.sha256(raw))
    }

    internal fun portableScript(runtime: Path, auth: Path, models: Path): String {
        fun literal(value: String) = JsonPrimitive(value).toString()
        val original = requireNotNull(javaClass.getResourceAsStream(resource)).use { it.readNBytes(65537) }
        require(original.size in 1..65536)
        val text = original.decodeToString(throwOnInvalidSequence = true)
            .replace("'/home/gerald/.local/share/pi/lib/node_modules/@earendil-works/pi-coding-agent/dist/index.js'", literal(runtime.toUri().toASCIIString()))
            .replace("'/home/gerald/.local/share/p0-v3-subscription/openai-only/auth.json'", literal(auth.toString()))
            .replace("'/home/gerald/.local/share/p0-v3-subscription/openai-only/no-model-overrides.json'", literal(models.toString()))
        require("/home/gerald" !in text && runtime.toUri().toASCIIString() in text) { "Packaged Pi bridge no longer supports exact portable projection" }
        return text
    }

    @Serializable private data class ModelIntent(val originalCustodySha256: String, val authBeforeSha256: String,
        val previousResultSha256: String?)
    @Serializable private data class ModelResult(val intentSha256: String, val authAfterSha256: String, val responseSha256: String)

    /** Keep refresh state under provider custody, never in captured generation data.
     * The original import is immutable. A failed/unknown model dispatch blocks the
     * lineage instead of adopting possibly rotated state or retrying the effect. */
    internal fun withWorkingAuth(context: PortableInstallContext, action: (Path, Path) -> ByteArray): ByteArray {
        val receipt = verifyPortable(context)
        val owner = portableReceiptPath(context).parent
        val work = owner.resolve("working")
        val working = work.resolve("auth.json")
        val models = work.resolve("no-model-overrides.json")
        val json = PortableInstallContract.json
        val emptyModels = "{}".encodeToByteArray()
        fun hash(path: Path): String {
            val data = ReleasePrivateFiles.read(path,65536)
            try { require(providerOnly(data)) { "Foreign provider in current OAuth custody" }; return ReleaseLocks.sha256(data) }
            finally { data.fill(0) }
        }
        return ReleasePrivateFiles.locked(owner) {
            val original = owner.resolve("auth.json")
            if (Files.notExists(work,NOFOLLOW_LINKS)) {
                Files.createDirectory(work,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
                ReleasePrivateFiles.sync(owner)
                val seed = ReleasePrivateFiles.read(original,65536)
                try { ReleasePrivateFiles.save(working,seed) }
                finally { seed.fill(0) }
                ReleasePrivateFiles.save(models,emptyModels)
            }
            ReleasePrivateFiles.directory(work)
            require(ReleasePrivateFiles.read(models,64).contentEquals(emptyModels))
            val names = Files.list(work).use { it.limit(200003).map { p -> p.fileName.toString() }.toList().toSet() }
            val records = names - setOf("auth.json","no-model-overrides.json")
            val originalPin = hash(original)
            var previous: String? = null
            var expected = originalPin
            require(records.size % 2 == 0 && records.size < 200000 && names.containsAll(setOf("auth.json","no-model-overrides.json"))) {
                "Previous portable model operation uncertain; no replay"
            }
            for (number in 1..(records.size / 2)) {
                val index = number.toString().padStart(5,'0')
                require("$index.intent.json" in records && "$index.result.json" in records) { "Foreign model request journal" }
                val intent = ReleasePrivateFiles.read(work.resolve("$index.intent.json"),1024)
                val result = ReleasePrivateFiles.read(work.resolve("$index.result.json"),1024)
                val before = PortableInstallContract.decodeCanonical<ModelIntent>(intent)
                val after = PortableInstallContract.decodeCanonical<ModelResult>(result)
                require(before == ModelIntent(receipt.sha256,expected,previous) && after.intentSha256 == ReleaseLocks.sha256(intent) &&
                    listOf(after.authAfterSha256,after.responseSha256).all(PortableInstallContract.digest::matches))
                previous = ReleaseLocks.sha256(result); expected = after.authAfterSha256
            }
            require(hash(working) == expected) { "Portable working OAuth state lacks exact original lineage" }
            val index = (records.size / 2 + 1).toString().padStart(5,'0')
            val intent = PortableInstallContract.canonical(json.encodeToJsonElement(ModelIntent.serializer(), ModelIntent(receipt.sha256,expected,previous)))
            ReleasePrivateFiles.save(work.resolve("$index.intent.json"),intent)
            val bytes = action(working,models)
            val result = ModelResult(ReleaseLocks.sha256(intent),hash(working),ReleaseLocks.sha256(bytes))
            ReleasePrivateFiles.save(work.resolve("$index.result.json"),PortableInstallContract.canonical(json.encodeToJsonElement(ModelResult.serializer(),result)))
            bytes
        }
    }

    fun issue():String {
        require(!Files.exists(root.resolve("auth.json"),NOFOLLOW_LINKS))
        ReleasePrivateFiles.directory(source.parent)
        val original=ReleasePrivateFiles.read(source,65536)
        val selected=try {
            val parsed=Json.parseToJsonElement(original.decodeToString(throwOnInvalidSequence=true)).jsonObject
            val record=requireNotNull(parsed["openai"]).jsonObject
            require(record["type"]?.jsonPrimitive?.content=="oauth" &&
                record["access"]?.jsonPrimitive?.content?.isNotBlank()==true &&
                record["refresh"]?.jsonPrimitive?.content?.isNotBlank()==true)
            Json.encodeToString(kotlinx.serialization.json.JsonObject(mapOf("openai" to record))).toByteArray()
        } finally { original.fill(0) }
        if (!Files.exists(root.parent,NOFOLLOW_LINKS)) {
            val parent=root.parent.parent
            ReleasePrivateFiles.directory(parent)
            Files.createDirectory(root.parent,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            ReleasePrivateFiles.sync(parent)
        }
        ReleasePrivateFiles.directory(root.parent)
        if (!Files.exists(root,NOFOLLOW_LINKS)) {
            Files.createDirectory(root,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            ReleasePrivateFiles.sync(root.parent)
        }
        ReleasePrivateFiles.directory(root)
        val intent=root.resolve("issue.intent.json")
        require(!Files.exists(intent,NOFOLLOW_LINKS))
        ReleasePrivateFiles.save(intent,"pi-openai-oauth-v2 owner-local provider-only custody\n".toByteArray())
        try {
            ReleasePrivateFiles.save(root.resolve("auth.json"),selected)
            val script=requireNotNull(javaClass.getResourceAsStream(resource)).use { it.readBytes() }
            ReleasePrivateFiles.save(root.resolve("pi_subscription_broker.mjs"),script)
            val result=root.resolve("issue.result.json")
            val bytes=Json.encodeToString(mapOf("provider" to "openai","mode" to "pi-openai-oauth-v2",
                "scriptSha256" to ReleaseLocks.sha256(script),"localCustodyOnly" to "true")).toByteArray()
            ReleasePrivateFiles.save(result,bytes)
            return ReleaseLocks.sha256(bytes)
        } finally { selected.fill(0) }
    }
    fun verify():String {
        ReleasePrivateFiles.directory(root)
        val intent=ReleasePrivateFiles.read(root.resolve("issue.intent.json"),1024)
        require(intent.contentEquals("pi-openai-oauth-v2 owner-local provider-only custody\n".toByteArray()))
        val result=ReleasePrivateFiles.read(root.resolve("issue.result.json"),8192)
        val record=Json.parseToJsonElement(result.decodeToString(throwOnInvalidSequence=true)).jsonObject
        require(record["provider"]?.jsonPrimitive?.content=="openai" &&
            record["mode"]?.jsonPrimitive?.content=="pi-openai-oauth-v2" &&
            record["scriptSha256"]?.jsonPrimitive?.content==
                ReleaseLocks.sha256(ReleasePrivateFiles.read(root.resolve("pi_subscription_broker.mjs"),65536)))
        val revision=ReleasePrivateFiles.read(root.resolve("script-v3.result.json"),8192)
        val scriptRecord=Json.parseToJsonElement(revision.decodeToString(throwOnInvalidSequence=true)).jsonObject
        require(scriptRecord["precedingCustodySha256"]?.jsonPrimitive?.content==ReleaseLocks.sha256(result) &&
            scriptRecord["scriptSha256"]?.jsonPrimitive?.content==scriptSha256() &&
            ReleaseLocks.sha256(ReleasePrivateFiles.read(root.resolve("pi_subscription_broker_v3.mjs"),65536))==scriptSha256())
        val auth=ReleasePrivateFiles.read(root.resolve("auth.json"),65536)
        try {
            val parsed=Json.parseToJsonElement(auth.decodeToString(throwOnInvalidSequence=true)).jsonObject
            require(parsed.keys==setOf("openai") && parsed.getValue("openai").jsonObject["type"]?.jsonPrimitive?.content=="oauth")
        } finally { auth.fill(0) }
        return ReleaseLocks.sha256(revision)
    }
    /** An original v2 script was already issued. Its bytes and result remain
     * immutable; v3 is a separate one-use journaled revision, never an ACK repair. */
    fun issueScriptRevision():String {
        ReleasePrivateFiles.directory(root)
        val previous=ReleasePrivateFiles.read(root.resolve("issue.result.json"),8192)
        require(!Files.exists(root.resolve("script-v3.intent.json"),NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("script-v3.result.json"),NOFOLLOW_LINKS) &&
            !Files.exists(root.resolve("pi_subscription_broker_v3.mjs"),NOFOLLOW_LINKS))
        val prior=Json.parseToJsonElement(previous.decodeToString(throwOnInvalidSequence=true)).jsonObject
        require(prior["scriptSha256"]?.jsonPrimitive?.content==
            ReleaseLocks.sha256(ReleasePrivateFiles.read(root.resolve("pi_subscription_broker.mjs"),65536)))
        val script=requireNotNull(javaClass.getResourceAsStream(resource)).use { it.readBytes() }
        val bytes=Json.encodeToString(mapOf("precedingCustodySha256" to ReleaseLocks.sha256(previous),
            "scriptSha256" to ReleaseLocks.sha256(script))).toByteArray()
        ReleasePrivateFiles.save(root.resolve("script-v3.intent.json"),bytes)
        ReleasePrivateFiles.save(root.resolve("pi_subscription_broker_v3.mjs"),script)
        ReleasePrivateFiles.save(root.resolve("script-v3.result.json"),bytes)
        return verify()
    }
}

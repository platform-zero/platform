package net.datamancy.acceptance

import java.io.InputStream
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import com.sun.security.auth.module.UnixSystem
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.serialization.Serializable
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*

/** Mirrored C1 protocol. No platform dependency, ambient capability, reconnect, or runner access. */
@Serializable internal data class ControlPin(val path: String, val sha256: String)
@OptIn(ExperimentalSerializationApi::class)
@Serializable internal data class ControlScope(val schemaVersion: Int, val suiteId: String,
    val generationId: String, val bundleSha256: String, val operation: String,
    val controllerSha256: String, val products: ControlPin, val manifest: ControlPin,
    val binding: ControlPin, val journalFile: String, val journalHeadSha256: String,
    val artifactRoot: String, val contexts: ControlPin?,
    @EncodeDefault(EncodeDefault.Mode.NEVER) val portableSite: ControlPin? = null)
@Serializable internal data class ControlBootstrap(val schemaVersion: Int, val suiteId: String,
    val scopeSha256: String, val scope: ControlScope, val socketPath: String,
    val capabilityBase64: String, val remainingMillis: Long)
@Serializable internal data class ControlRequestBody(val schemaVersion: Int, val suiteId: String,
    val scopeSha256: String, val sequence: Long, val operation: String, val payload: JsonElement)
@Serializable internal data class ControlReplyBody(val schemaVersion: Int, val suiteId: String,
    val scopeSha256: String, val sequence: Long, val operation: String, val status: String,
    val payload: JsonElement?, val errorCode: String?)
@Serializable internal data class ControlEnvelope(val body: JsonObject, val mac: String)
@Serializable internal data class ControlNativeBegin(val caseDirectory: String, val phaseIntent: ControlPin,
    val journalFile: String, val journalHeadSha256: String, val bundleSha256: String,
    val targetMemberName: String, val targetFingerprint: String)
@Serializable internal data class ControlNativeComplete(val caseDirectory: String, val claimSha256: String,
    val resultSha256: String)
@Serializable internal data class ControlNativeClaim(val invocationId: String, val generationId: String,
    val serviceId: String, val trialId: String, val candidate: CandidateIdentity, val manifestSha256: String,
    val targetMemberName: String, val targetFingerprint: String, val phase: ExecutionPhase,
    val caseIntentSha256: String, val contextSha256: String, val claimSha256: String)
@Serializable internal data class ControlNativeCompletion(val invocationId: String, val claimSha256: String,
    val resultSha256: String)
@Serializable internal data class ControlRssPhaseRequest(val schemaVersion: Int = 1, val trialId: String,
    val generationId: String, val phase: String, val stagedOnly: Boolean, val bundleSha256: String,
    val inventorySha256: String, val manifestSha256: String, val intentSha256: String,
    val journalHead: String, val artifactRoot: String, val phaseIntentPath: String, val phaseResultPath: String)
@Serializable internal data class ControlRssPhaseBegin(val trialId: String, val generationId: String,
    val phase: String, val stagedOnly: Boolean, val bundleSha256: String, val inventorySha256: String,
    val manifestSha256: String, val intentSha256: String, val phaseClaimSha256: String)
@Serializable internal data class ControlRssPhaseFinish(val trialId: String, val generationId: String,
    val phase: String, val phaseClaimSha256: String, val resultSha256: String)
@Serializable internal data class ControlCasePrepare(val caseDirectory: String, val invocationId: String,
    val evidenceKey: String, val proposedContext: ControlPin)
@Serializable internal data class ControlCasePrepared(val invocationId: String, val mode: String,
    val context: JsonObject)
@Serializable internal data class ControlCaseStart(val caseDirectory: String, val caseIntentSha256: String,
    val contextSha256: String)
@Serializable internal data class ControlClientNative(val containerId: String, val pid: Int,
    val netnsInode: Long, val clientIp: String, val imageId: String)
@Serializable internal data class ControlCaseStarted(val invocationId: String, val mode: String,
    val client: ControlClientNative?)
@Serializable internal data class ControlCaseGate(val schemaVersion: Int, val invocationId: String,
    val mode: String, val caseIntentSha256: String, val contextSha256: String,
    val client: ControlClientNative?, val ingress: ControlPin?, val sourceStopped: ControlPin?,
    val privateReadiness: ControlPin?)
@Serializable internal data class ControlCaseAwaited(val invocationId: String, val exitCode: Int,
    val finished: Boolean, val nativeReceipt: ControlPin?)
@Serializable internal data class ControlCaseFenced(val invocationId: String,
    val clientFence: ControlPin?, val bridgeRemoval: ControlPin?)
@Serializable internal data class ControlNativeSpoolRequest(val schemaVersion: Int, val invocationId: String,
    val sequence: Int, val family: String, val request: JsonObject)
@Serializable internal data class ControlNativeSpoolResult(val schemaVersion: Int, val invocationId: String,
    val sequence: Int, val family: String, val requestSha256: String, val result: JsonObject)
@Serializable internal data class ControlCaseNative(val caseDirectory: String, val family: String,
    val request: ControlPin)
@Serializable internal data class ControlCaseNativeReply(val invocationId: String, val family: String,
    val requestSha256: String, val result: JsonObject)

internal interface QualificationCaseRuntime {
    fun prepare(caseDir: Path, case: FunctionalCase, invocationId: String, proposed: ControlPin): ControlCasePrepared
    fun start(invocation: CaseInvocation, caseDir: Path): ControlCaseStarted
    fun await(invocation: CaseInvocation, caseDir: Path): ControlCaseAwaited
    fun fence(invocation: CaseInvocation, caseDir: Path): ControlCaseFenced
    fun native(caseDir: Path, family: String, request: ControlPin,
        progress: () -> Unit = {}): ControlCaseNativeReply
}

internal class CaseNativeSpool(private val caseDir: Path, private val invocation: CaseInvocation,
    private val control: QualificationCaseRuntime, private val deadlineNanos: Long) {
    private val json = ControlWire.json
    private val requestRoot = caseDir.resolve("control-requests")
    private val resultRoot = caseDir.resolve("control-results")
    private var next = 1
    private var poisoned = false
    init {
        val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        for (root in listOf(requestRoot, resultRoot)) {
            Files.createDirectory(root, mode)
            FileChannel.open(caseDir, READ).use { it.force(true) }
        }
    }
    /** One new contiguous request per pump; never resends an uncertain native action. */
    fun serviceOne(alive: () -> Boolean = { true }, progress: () -> Unit = {}): Boolean {
        require(!poisoned) { "Native spool attempt uncertain" }
        ControlWire.requireBefore(deadlineNanos)
        val stem = next.toString().padStart(8, '0')
        val requestFile = requestRoot.resolve("$stem.json")
        val marker = requestRoot.resolve("$stem.ready")
        if (!Files.exists(marker, NOFOLLOW_LINKS)) return false
        ControlWire.protectedBytes(marker, 0)
        val bytes = ControlWire.protectedBytes(requestFile, 65536)
        val decoded = json.decodeFromJsonElement<ControlNativeSpoolRequest>(ControlWire.canonical(bytes))
        require(json.encodeToString(decoded).encodeToByteArray().contentEquals(bytes) &&
            decoded.schemaVersion == 1 && decoded.sequence == next && decoded.invocationId == invocation.invocationId &&
            decoded.family in setOf("OBSERVABILITY", "OPENSEARCH", "CROWDSEC", "QBITTORRENT",
                "OFFICE_CALLBACK", "RSS", "PROVIDER", "BACKUP", "MANAGED", "IDENTITY", "MASTODON") &&
            decoded.request.isNotEmpty()) { "Unbound native spool request" }
        val digest = ControlWire.sha(bytes)
        progress()
        require(alive()) { "Runner exited before native effect" }
        ControlWire.requireBefore(deadlineNanos)
        poisoned = true // Retain an uncertain intent even if the actor or persistence throws.
        val native = control.native(caseDir, decoded.family, ControlPin(requestFile.toString(), digest)) {
            progress()
            require(alive()) { "Runner exited during native effect" }
            ControlWire.requireBefore(deadlineNanos)
        }
        progress()
        require(alive()) { "Runner exited during native effect" }
        ControlWire.requireBefore(deadlineNanos)
        require(native.invocationId == invocation.invocationId && native.family == decoded.family &&
            native.requestSha256 == digest && native.result.isNotEmpty()) { "Foreign native actor result" }
        val result = ControlNativeSpoolResult(1, invocation.invocationId, next, decoded.family, digest, native.result)
        val output = json.encodeToString(result).encodeToByteArray()
        require(output.size in 1..65536)
        FileChannel.open(resultRoot.resolve("$stem.json"), setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { file ->
            val buffer = ByteBuffer.wrap(output)
            while (buffer.hasRemaining()) file.write(buffer)
            file.force(true)
        }
        FileChannel.open(resultRoot, READ).use { it.force(true) }
        val ready = resultRoot.resolve("$stem.ready")
        FileChannel.open(ready, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))).use { it.force(true) }
        FileChannel.open(resultRoot, READ).use { it.force(true) }
        next++
        poisoned = false
        return true
    }
    fun requireDrained() {
        require(!poisoned)
        val expected = (1 until next).flatMap { sequence ->
            val stem = sequence.toString().padStart(8, '0')
            listOf("$stem.json", "$stem.ready")
        }.toSet()
        fun census(root: Path): Set<String> = Files.list(root).use { entries ->
            val paths = entries.limit(2049).toList()
            require(paths.size <= 2048) { "Unbounded native spool" }
            paths.map { it.fileName.toString() }.toSet().also { require(it.size == paths.size) }
        }
        require(census(requestRoot) == expected && census(resultRoot) == expected) {
            "Pending or foreign native request/result"
        }
        for (sequence in 1 until next) {
            val stem = sequence.toString().padStart(8, '0')
            ControlWire.protectedBytes(requestRoot.resolve("$stem.ready"), 0)
            ControlWire.protectedBytes(resultRoot.resolve("$stem.ready"), 0)
            val requestBytes = ControlWire.protectedBytes(requestRoot.resolve("$stem.json"), 65536)
            val responseBytes = ControlWire.protectedBytes(resultRoot.resolve("$stem.json"), 65536)
            val request = json.decodeFromJsonElement<ControlNativeSpoolRequest>(ControlWire.canonical(requestBytes))
            val response = json.decodeFromJsonElement<ControlNativeSpoolResult>(ControlWire.canonical(responseBytes))
            require(request.sequence == sequence && request.invocationId == invocation.invocationId &&
                response.sequence == sequence && response.invocationId == invocation.invocationId &&
                response.family == request.family && response.requestSha256 == ControlWire.sha(requestBytes) &&
                json.encodeToString(request).encodeToByteArray().contentEquals(requestBytes) &&
                json.encodeToString(response).encodeToByteArray().contentEquals(responseBytes)) {
                "Changed native spool completion"
            }
        }
    }
}

internal object ControlWire {
    val json = Json { encodeDefaults = true; explicitNulls = true; prettyPrint = false; ignoreUnknownKeys = false }
    private val hex = Regex("[a-f0-9]{64}")
    fun sha(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it) }
    fun utf8(bytes: ByteArray): String = StandardCharsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(bytes)).toString()
    fun canonical(bytes: ByteArray): JsonObject {
        val text = utf8(bytes)
        val value = json.parseToJsonElement(text) as? JsonObject ?: throw IllegalArgumentException("Control frame refused")
        require(json.encodeToString(JsonObject.serializer(), value) == text) { "Noncanonical control frame" }
        return value
    }
    fun mac(secret: ByteArray, domain: String, body: ByteArray): String {
        val hmac = Mac.getInstance("HmacSHA256")
        hmac.init(SecretKeySpec(secret, "HmacSHA256"))
        return hmac.doFinal(domain.encodeToByteArray() + body).joinToString("") { "%02x".format(it) }
    }
    fun checkedMac(expected: String, received: String): Boolean = hex.matches(received) &&
        MessageDigest.isEqual(expected.encodeToByteArray(), received.encodeToByteArray())
    fun phaseIntentPath(scope: ControlScope, trialId: String, phase: ExecutionPhase): Path {
        val prefix = when (scope.operation) {
            "execute-staged" -> "staged"
            "execute-qualified" -> "phase"
            "execute-portable-case" -> "portable-case"
            else -> error("Unknown qualification control operation")
        }
        require(trialId.matches(Regex("[a-z][a-z0-9-]{0,95}")))
        return Path.of(scope.journalFile).parent.resolve("$prefix-$trialId-${phase.name.lowercase()}.intent.json")
    }
    fun admissionDeadline(startNanos: Long, remainingMillis: Long): Long {
        require(remainingMillis in 1..TimeUnit.HOURS.toMillis(8)) { "Invalid control deadline" }
        return startNanos + TimeUnit.MILLISECONDS.toNanos(remainingMillis)
    }
    fun requireBefore(deadlineNanos: Long, nowNanos: Long = System.nanoTime()) {
        require(!Thread.currentThread().isInterrupted) { "Control interrupted" }
        require(nowNanos < deadlineNanos) { "Control deadline exceeded" }
    }
    fun protectedBytes(path: Path, maximum: Int): ByteArray {
        require(maximum in 0..4194304)
        val before = Files.readAttributes(path, "unix:dev,ino,uid,nlink,mode,size", NOFOLLOW_LINKS)
        require(Files.isRegularFile(path, NOFOLLOW_LINKS) &&
            Files.getPosixFilePermissions(path, NOFOLLOW_LINKS) == PosixFilePermissions.fromString("rw-------") &&
            (before["uid"] as Number).toLong() == UnixSystem().uid &&
            (before["nlink"] as Number).toInt() == 1)
        return FileChannel.open(path, setOf(READ, NOFOLLOW_LINKS)).use { channel ->
            val length = channel.size()
            require(length in (if (maximum == 0) 0L..0L else 1L..maximum.toLong()))
            val buffer = ByteBuffer.allocate(length.toInt() + 1)
            while (buffer.hasRemaining()) {
                val n = channel.read(buffer)
                if (n == -1) break
                require(n > 0) { "Native file read stalled" }
            }
            require(buffer.position().toLong() == length && channel.size() == length &&
                before == Files.readAttributes(path, "unix:dev,ino,uid,nlink,mode,size", NOFOLLOW_LINKS)) {
                "Native record changed during read"
            }
            buffer.array().copyOf(length.toInt())
        }
    }
    fun gateProof(caseDir: Path, pin: ControlPin, name: String) {
        val directory = caseDir.resolve("owner-proofs")
        require(name in setOf("ingress-intent", "source-stopped", "private-readiness") &&
            pin.path == "owner-proofs/$name.json" &&
            Files.isDirectory(directory, NOFOLLOW_LINKS) && directory.toRealPath() == directory &&
            Files.getPosixFilePermissions(directory, NOFOLLOW_LINKS) ==
                PosixFilePermissions.fromString("rwx------") &&
            (Files.getAttribute(directory, "unix:uid", NOFOLLOW_LINKS) as Number).toLong() == UnixSystem().uid &&
            sha(protectedBytes(caseDir.resolve(pin.path), 4194304)) == pin.sha256) {
            "Changed fixed case-relative owner proof"
        }
    }
    fun pin(path: Path): ControlPin {
        require(path.isAbsolute && path.normalize() == path && Files.isRegularFile(path, NOFOLLOW_LINKS) &&
            path.toRealPath() == path && Files.size(path) in 1..4194304)
        return ControlPin(path.toString(), sha(Files.readAllBytes(path)))
    }
    /** Pure reply verification; a lost or malformed reply is never retried by the caller. */
    fun reply(raw: ByteArray, secret: ByteArray, request: ControlRequestBody): JsonElement {
        val response = canonical(raw)
        require(response.keys == setOf("body", "mac"))
        val envelope = json.decodeFromJsonElement<ControlEnvelope>(response)
        val rawBody = json.encodeToString(JsonObject.serializer(), envelope.body).encodeToByteArray()
        require(checkedMac(mac(secret, "response\n", rawBody), envelope.mac))
        val answer = json.decodeFromJsonElement<ControlReplyBody>(envelope.body)
        require(envelope.body.keys == setOf("schemaVersion", "suiteId", "scopeSha256", "sequence",
            "operation", "status", "payload", "errorCode") && answer.schemaVersion == 1 &&
            answer.suiteId == request.suiteId && answer.scopeSha256 == request.scopeSha256 &&
            answer.sequence == request.sequence && answer.operation == request.operation &&
            json.encodeToString(answer).encodeToByteArray().contentEquals(rawBody) &&
            (answer.status == "OK" && answer.errorCode == null && answer.payload != null ||
                answer.status == "REFUSED" && answer.payload == null && answer.errorCode in
                setOf("INVALID", "DENIED", "UNCERTAIN", "DEADLINE", "INTERNAL"))) { "Control reply refused" }
        require(answer.status == "OK") { "Control operation refused" }
        return requireNotNull(answer.payload)
    }
}

/** Owns a single socket and one-shot capability only in memory; close is never a replay permit. */
internal class QualificationControlClient private constructor(val scope: ControlScope, internal val binding: ExecutionBinding,
    private val secret: ByteArray,
    private val socket: SocketChannel, private val selector: Selector, private val deadline: Long) : AutoCloseable {
    private var sequence = 0L
    private var broken = false
    private val json get() = ControlWire.json
    private fun tick(progress: () -> Unit) {
        require(!broken) { "Control attempt uncertain" }
        progress()
        ControlWire.requireBefore(deadline)
    }
    private fun waitFor(interest: Int, progress: () -> Unit) {
        tick(progress)
        val nanos = deadline - System.nanoTime()
        socket.register(selector, interest)
        val ready = selector.select(maxOf(1L, minOf(1000L, TimeUnit.NANOSECONDS.toMillis(nanos))))
        require(ready > 0 || deadline > System.nanoTime()) { "Control deadline exceeded" }
        selector.selectedKeys().clear()
        tick(progress)
    }
    private fun write(bytes: ByteArray, progress: () -> Unit) {
        require(bytes.size in 1..65536)
        val frame = ByteBuffer.allocate(bytes.size + 4).order(ByteOrder.BIG_ENDIAN).putInt(bytes.size).put(bytes)
        frame.flip()
        while (frame.hasRemaining()) {
            tick(progress)
            if (socket.write(frame) == 0) waitFor(SelectionKey.OP_WRITE, progress)
        }
        tick(progress)
    }
    private fun readInto(buffer: ByteBuffer, progress: () -> Unit) {
        while (buffer.hasRemaining()) {
            tick(progress)
            val count = socket.read(buffer)
            require(count >= 0) { "Control reply absent" }
            if (count == 0) waitFor(SelectionKey.OP_READ, progress)
        }
        tick(progress)
    }
    private fun read(progress: () -> Unit): ByteArray {
        val header = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN)
        readInto(header, progress); header.flip()
        val size = header.int.toLong() and 0xffffffffL
        require(size in 1..65536) { "Control reply size refused" }
        val content = ByteBuffer.allocate(size.toInt())
        readInto(content, progress)
        return content.array()
    }
    internal fun request(operation: String, payload: JsonElement, progress: () -> Unit = {}): JsonElement {
        require(operation in setOf("HELLO", "NATIVE_CASE_BEGIN", "NATIVE_CASE_COMPLETE",
            "RSS_PHASE_BEGIN", "RSS_PHASE_COMPLETE", "RSS_CASE_BEGIN", "RSS_CASE_COMPLETE",
            "CASE_PREPARE", "CASE_START", "CASE_NATIVE", "CASE_AWAIT", "CASE_FENCE"))
        require(!broken) { "Control attempt is uncertain" }
        try {
            val next = ++sequence
            val body = ControlRequestBody(1, scope.suiteId, ControlWire.sha(json.encodeToString(scope).encodeToByteArray()),
                next, operation, payload)
            val bodyBytes = json.encodeToString(body).encodeToByteArray()
            val request = ControlEnvelope(ControlWire.canonical(bodyBytes), ControlWire.mac(secret, "request\n", bodyBytes))
            write(json.encodeToString(request).encodeToByteArray(), progress)
            val response = read(progress)
            ControlWire.requireBefore(deadline)
            return ControlWire.reply(response, secret, body).also { ControlWire.requireBefore(deadline) }
        } catch (_: Exception) {
            broken = true
            runCatching { close() }
            throw IllegalStateException("Qualification control uncertain; no replay")
        }
    }
    override fun close() {
        broken = true
        var failed = false
        try { socket.close() } catch (_: Exception) { failed = true }
        finally {
            try { selector.close() } catch (_: Exception) { failed = true }
            finally { secret.fill(0) }
        }
        if (failed) throw IllegalStateException("Control cleanup uncertain")
    }

    companion object {
        private val hash = Regex("[a-f0-9]{64}")
        internal fun bootstrap(input: InputStream, admissionStartNanos: Long): ControlBootstrap {
            // One bounded frame; parent closes stdin after writing, but we never block awaiting EOF.
            val deadline = admissionStartNanos + TimeUnit.SECONDS.toNanos(10)
            fun bytes(size: Int): ByteArray {
                val buffer = ByteArray(size); var offset = 0
                while (offset < size) {
                    require(!Thread.currentThread().isInterrupted && System.nanoTime() < deadline) { "Bootstrap absent" }
                    val available = input.available()
                    if (available == 0) {
                        require(input !is java.io.ByteArrayInputStream) { "Bootstrap truncated" }
                        try { Thread.sleep(10) } catch (_: InterruptedException) {
                            Thread.currentThread().interrupt()
                            throw IllegalStateException("Bootstrap interrupted")
                        }
                        continue
                    }
                    val read = input.read(buffer, offset, minOf(size - offset, available))
                    require(read > 0) { "Bootstrap truncated" }
                    offset += read
                }
                return buffer
            }
            val length = ByteBuffer.wrap(bytes(4)).order(ByteOrder.BIG_ENDIAN).int.toLong() and 0xffffffffL
            require(length in 1..16384) { "Bootstrap size refused" }
            val raw = bytes(length.toInt())
            ControlWire.requireBefore(deadline)
            require(input.available() == 0) { "Bootstrap trailing bytes" }
            val value = ControlWire.canonical(raw)
            require(value.keys == setOf("schemaVersion", "suiteId", "scopeSha256", "scope", "socketPath",
                "capabilityBase64", "remainingMillis"))
            return ControlWire.json.decodeFromJsonElement<ControlBootstrap>(value).also {
                require(ControlWire.json.encodeToString(it).encodeToByteArray().contentEquals(raw))
                ControlWire.requireBefore(deadline)
            }
        }
        internal fun open(operation: String, args: List<String>, input: InputStream = System.`in`): QualificationControlClient {
            val admissionStart = System.nanoTime()
            val start = try { bootstrap(input, admissionStart) }
                catch (_: Exception) { throw IllegalStateException("Private bootstrap refused") }
                finally {
                    try { input.close() } catch (_: Exception) {
                        throw IllegalStateException("Private bootstrap cleanup uncertain")
                    }
                }
            val deadline = ControlWire.admissionDeadline(admissionStart, start.remainingMillis)
            ControlWire.requireBefore(deadline)
            val scope = start.scope
            val json = ControlWire.json
            require(operation in setOf("execute-staged", "execute-qualified", "execute-portable-case") && args.size in 6..7 &&
                (operation != "execute-portable-case" || (scope.portableSite != null && args.size == 7 && scope.contexts != null)) &&
                start.schemaVersion == 1 && scope.schemaVersion == 1 && start.suiteId == scope.suiteId &&
                hash.matches(start.scopeSha256) && hash.matches(scope.bundleSha256) &&
                hash.matches(scope.controllerSha256) && hash.matches(scope.journalHeadSha256) &&
                ControlWire.sha(json.encodeToString(scope).encodeToByteArray()) == start.scopeSha256 &&
                scope.operation == operation && scope.journalHeadSha256 == args[4] &&
                scope.generationId.matches(Regex("q-[a-f0-9]{12}")) &&
                scope.suiteId.matches(Regex("[a-f0-9]{24}")) &&
                scope.suiteId == ControlWire.sha(("p0v3-qualification-control-v1\n${scope.controllerSha256}\n" +
                    "${scope.binding.sha256}\n${scope.journalHeadSha256}\n$operation\n").encodeToByteArray()).take(24) &&
                scope.journalFile == args[3] && scope.artifactRoot == args[5] &&
                Files.isDirectory(Path.of(scope.artifactRoot).parent, NOFOLLOW_LINKS) &&
                scope.products == ControlWire.pin(Path.of(args[0])) &&
                scope.manifest == ControlWire.pin(Path.of(args[1])) &&
                scope.binding == ControlWire.pin(Path.of(args[2])) &&
                scope.contexts == args.getOrNull(6)?.let { ControlWire.pin(Path.of(it)) } &&
                Path.of(scope.artifactRoot).isAbsolute && Path.of(scope.artifactRoot).normalize() == Path.of(scope.artifactRoot) &&
                Path.of(scope.journalFile).isAbsolute && Path.of(scope.journalFile).normalize() == Path.of(scope.journalFile) &&
                start.remainingMillis in 1..TimeUnit.HOURS.toMillis(8)) { "Control scope refused" }
            ControlWire.requireBefore(deadline)
            val bindingBytes = ControlWire.protectedBytes(Path.of(args[2]), 1048576)
            require(ControlWire.sha(bindingBytes) == scope.binding.sha256)
            val bindingWire = json.parseToJsonElement(bindingBytes.decodeToString(throwOnInvalidSequence = true)).jsonObject
            require(bindingWire["portableSite"] != JsonNull) { "Null portable binding cannot select historical BEGIN" }
            val bound = json.decodeFromJsonElement<ExecutionBinding>(bindingWire)
            require(bound.generationId == scope.generationId &&
                Files.isRegularFile(Path.of(scope.journalFile), NOFOLLOW_LINKS) &&
                Path.of(scope.journalFile).toRealPath() == Path.of(scope.journalFile)) { "Control binding refused" }
            val siteBinding = bound.portableSite
            require(operation != "execute-portable-case" || siteBinding != null)
            val endpoint = if (siteBinding == null) {
                require(scope.portableSite == null &&
                    start.socketPath == "/mnt/media/p0-v3/release-generations/${scope.generationId}/qc/${scope.suiteId}/c.sock" &&
                    start.socketPath.toByteArray(StandardCharsets.UTF_8).size <= 103) { "Historical control socket refused" }
                Path.of(start.socketPath)
            } else {
                // The scope's controller hash selects the Acceptance executable, not the
                // Platform controller in the site projection. The authenticated exact pin
                // carries the independently selected Platform identity across this boundary.
                require(scope.portableSite == ControlPin(siteBinding.pin.path, siteBinding.pin.sha256)) {
                    "Portable control pin differs from BEGIN binding"
                }
                val selected = requireNotNull(bound.selectedSite())
                require(selected.controlSocket == start.socketPath) { "Foreign portable control socket" }
                selected.runtimeDirectory()
                selected.requireArtifactRoot(Path.of(scope.artifactRoot))
                selected.socket()
            }
            val capability = Base64.getDecoder().decode(start.capabilityBase64)
            require(capability.size == 32 && Base64.getEncoder().encodeToString(capability) == start.capabilityBase64)
            ControlWire.requireBefore(deadline)
            val channel = try { SocketChannel.open(StandardProtocolFamily.UNIX) } catch (_: Exception) {
                capability.fill(0)
                throw IllegalStateException("Qualification control admission refused")
            }
            val selector = try { Selector.open() } catch (_: Exception) {
                capability.fill(0)
                runCatching { channel.close() }
                throw IllegalStateException("Qualification control admission refused")
            }
            try {
                channel.configureBlocking(false)
                val address = UnixDomainSocketAddress.of(endpoint)
                if (!channel.connect(address)) {
                    while (true) {
                        ControlWire.requireBefore(deadline)
                        if (channel.finishConnect()) break
                        channel.register(selector, SelectionKey.OP_CONNECT)
                        selector.select(minOf(100L, maxOf(1L, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()))))
                        selector.selectedKeys().clear()
                    }
                }
                ControlWire.requireBefore(deadline)
                val client = QualificationControlClient(scope, bound, capability, channel, selector, deadline)
                val response = client.request("HELLO", buildJsonObject { put("scopeSha256", start.scopeSha256) })
                require(response == buildJsonObject { put("scopeSha256", start.scopeSha256) })
                return client
            } catch (_: Exception) {
                capability.fill(0)
                runCatching { channel.close() }
                runCatching { selector.close() }
                throw IllegalStateException("Qualification control admission refused")
            }
        }
    }
}

/** Typed callbacks only; cannot make a generic native or client request. */
internal class QualificationControlOperations(private val client: QualificationControlClient) :
    NativeQualificationCaseOperation, RssQualificationCaseOperation, QualificationCaseRuntime {
    private val json get() = ControlWire.json
    private val prepared = mutableMapOf<String, QualificationMode>()
    private val gates = mutableMapOf<String, ControlCaseGate>()
    internal fun requirePortablePhase(binding: ExecutionBinding, artifactRoot: Path, portableCaseOnly: Boolean = false) {
        require(binding.portableSite != null && client.binding == binding &&
            (client.scope.operation == "execute-portable-case") == portableCaseOnly &&
            client.scope.artifactRoot == artifactRoot.toString()) { "Phase differs from authenticated portable BEGIN" }
    }
    internal fun requirePortableCaseInputs(binding: ExecutionBinding, artifactRoot: Path, inventory: Path,
        manifest: Path, journal: Path, head: String, contexts: Path) {
        requirePortablePhase(binding, artifactRoot, portableCaseOnly = true)
        val scope = client.scope
        require(scope.products == ControlWire.pin(inventory) && scope.manifest == ControlWire.pin(manifest) &&
            scope.contexts == ControlWire.pin(contexts) && scope.journalFile == journal.toString() &&
            scope.journalHeadSha256 == head) { "Engineering inputs differ from authenticated BEGIN" }
    }
    override fun prepare(caseDir: Path, case: FunctionalCase, invocationId: String, proposed: ControlPin): ControlCasePrepared {
        val mode = QualificationExecutionPolicy.mode(case)
        val site = client.binding.selectedSite()
        if (site != null) require(caseDir == Path.of(client.scope.artifactRoot).resolve(case.evidenceKey())) {
            "CASE_PREPARE is outside the authenticated portable phase"
        }
        val value = decode(client.request("CASE_PREPARE", json.encodeToJsonElement(
            ControlCasePrepare(caseDir.toString(), invocationId, case.evidenceKey(), proposed))),
            ControlCasePrepared.serializer())
        site?.let {
            val route = value.context[RunnerInputs.portableCaseUrl]?.jsonPrimitive?.also { url -> require(url.isString) }?.content
            Coverage.requirePortableCaseUrl(case, it, route)
        }
        require(value.invocationId == invocationId && value.mode == mode.name && value.context.isNotEmpty() &&
            prepared.putIfAbsent(invocationId, mode) == null) { "Foreign prepared case" }
        return value
    }
    override fun start(invocation: CaseInvocation, caseDir: Path): ControlCaseStarted {
        val mode = requireNotNull(prepared[invocation.invocationId])
        val selected = client.binding.portableSite
        if (selected != null || invocation.binding.portableSite != null) {
            require(invocation.binding == client.binding &&
                caseDir == Path.of(client.scope.artifactRoot).resolve(invocation.evidenceKey())) {
                "Case differs from authenticated portable BEGIN"
            }
            if (mode == QualificationMode.QCLIENT_RUNNER) {
                val copy = caseDir.resolve("owner-proofs/portable-site.json")
                PortableAcceptanceSite.read(copy, requireNotNull(selected).pin.sha256)
            }
        }
        val value = decode(client.request("CASE_START", json.encodeToJsonElement(ControlCaseStart(caseDir.toString(),
            sha(caseDir.resolve("intent.json")), sha(caseDir.resolve("context.json"))))), ControlCaseStarted.serializer())
        require(value.invocationId == invocation.invocationId && value.mode == prepared[invocation.invocationId]!!.name &&
            ((prepared[invocation.invocationId] == QualificationMode.HOST_NATIVE && value.client == null) ||
                (prepared[invocation.invocationId] != QualificationMode.HOST_NATIVE && value.client != null))) {
            "Foreign case start"
        }
        val gatePath = caseDir.resolve("qualification-case-gate.json")
        val gateBytes = ControlWire.protectedBytes(gatePath, 65536)
        val gate = json.decodeFromJsonElement<ControlCaseGate>(ControlWire.canonical(gateBytes))
        require(json.encodeToString(gate).encodeToByteArray().contentEquals(gateBytes))
        require(gate.schemaVersion == 2 && gate.invocationId == invocation.invocationId &&
            gate.mode == value.mode && gate.client == value.client &&
            gate.caseIntentSha256 == sha(caseDir.resolve("intent.json")) &&
            gate.contextSha256 == sha(caseDir.resolve("context.json")) &&
            (invocation.binding.phase == ExecutionPhase.RESTORE || gate.sourceStopped == null) &&
            (invocation.binding.phase != ExecutionPhase.RESTORE || gate.sourceStopped != null) &&
            (value.mode != QualificationMode.QCLIENT_RUNNER.name || gate.ingress != null)) {
            "Unbound post-start native gate"
        }
        gate.ingress?.let { ControlWire.gateProof(caseDir, it, "ingress-intent") }
        gate.sourceStopped?.let { ControlWire.gateProof(caseDir, it, "source-stopped") }
        gate.privateReadiness?.let { ControlWire.gateProof(caseDir, it, "private-readiness") }
        gates[invocation.invocationId] = gate
        return value
    }
    override fun await(invocation: CaseInvocation, caseDir: Path): ControlCaseAwaited {
        require(prepared[invocation.invocationId] == QualificationMode.QCLIENT_RUNNER)
        val value = decode(client.request("CASE_AWAIT", buildJsonObject { put("caseDirectory", caseDir.toString()) }),
            ControlCaseAwaited.serializer())
        require(value.invocationId == invocation.invocationId &&
            (value.nativeReceipt == null || value.nativeReceipt.sha256.matches(Regex("[a-f0-9]{64}")))) {
            "Native client runner did not complete"
        }
        return value
    }
    override fun fence(invocation: CaseInvocation, caseDir: Path): ControlCaseFenced {
        val value = decode(client.request("CASE_FENCE", buildJsonObject { put("caseDirectory", caseDir.toString()) }),
            ControlCaseFenced.serializer())
        val gate = requireNotNull(gates[invocation.invocationId]) { "No original case start gate" }
        require(value.invocationId == invocation.invocationId &&
            (value.clientFence != null) == (gate.client != null) &&
            (value.bridgeRemoval != null) == (gate.ingress != null)) { "Incomplete case fence" }
        return value
    }
    override fun native(caseDir: Path, family: String, request: ControlPin,
        progress: () -> Unit): ControlCaseNativeReply {
        require(family in setOf("OBSERVABILITY", "OPENSEARCH", "CROWDSEC", "QBITTORRENT",
            "OFFICE_CALLBACK", "RSS", "PROVIDER", "BACKUP", "MANAGED", "IDENTITY", "MASTODON") &&
            Path.of(request.path).parent == caseDir.resolve("control-requests") &&
            ControlWire.sha(ControlWire.protectedBytes(Path.of(request.path), 65536)) == request.sha256)
        return decode(client.request("CASE_NATIVE", json.encodeToJsonElement(
            ControlCaseNative(caseDir.toString(), family, request)), progress), ControlCaseNativeReply.serializer())
    }
    private fun <T> decode(element: JsonElement, serializer: kotlinx.serialization.KSerializer<T>): T =
        json.decodeFromJsonElement(serializer, element)
    private fun sha(path: Path) = ControlWire.sha(Files.readAllBytes(path))
    private fun pin(path: Path) = ControlPin(path.toString(), sha(path))
    internal fun nativePhaseIntentPath(invocation: CaseInvocation): Path =
        ControlWire.phaseIntentPath(client.scope, invocation.binding.trialId, invocation.binding.phase)
    override fun beginNative(invocation: CaseInvocation, caseDir: Path, caseIntentSha256: String,
        contextSha256: String, targetMemberName: String, targetFingerprint: String): NativeQualificationCaseClaim {
        require(sha(caseDir.resolve("intent.json")) == caseIntentSha256 &&
            sha(caseDir.resolve("context.json")) == contextSha256)
        val scope = client.scope
        val payload = json.encodeToJsonElement(ControlNativeBegin(caseDir.toString(), pin(nativePhaseIntentPath(invocation)),
            scope.journalFile, scope.journalHeadSha256, scope.bundleSha256, targetMemberName, targetFingerprint))
        val value = decode(client.request("NATIVE_CASE_BEGIN", payload), ControlNativeClaim.serializer())
        return NativeQualificationCaseClaim(value.invocationId, value.generationId, value.serviceId, value.trialId,
            value.candidate, value.manifestSha256, value.targetMemberName, value.targetFingerprint,
            value.phase, value.caseIntentSha256, value.contextSha256, value.claimSha256)
    }
    override fun complete(invocation: CaseInvocation, caseDir: Path, claimSha256: String,
        resultSha256: String): NativeQualificationCaseCompletion {
        require(sha(caseDir.resolve("result.json")) == resultSha256)
        val value = decode(client.request("NATIVE_CASE_COMPLETE", json.encodeToJsonElement(
            ControlNativeComplete(caseDir.toString(), claimSha256, resultSha256))), ControlNativeCompletion.serializer())
        return NativeQualificationCaseCompletion(value.invocationId, value.claimSha256, value.resultSha256)
    }
    private val phaseRequests = mutableMapOf<String, ControlPin>()
    private fun phaseKey(invocation: PhaseInvocation) = "${invocation.binding.trialId}-${invocation.binding.phase.name}-${invocation.stagedOnly}"
    private fun phaseRequest(invocation: PhaseInvocation, phaseIntentPath: Path, phaseResultPath: Path,
        inventorySha256: String, manifestSha256: String, bundleSha256: String, intentSha256: String): ControlPin {
        val scope = client.scope
        val request = ControlRssPhaseRequest(trialId = invocation.binding.trialId,
            generationId = invocation.binding.generationId, phase = invocation.binding.phase.name,
            stagedOnly = invocation.stagedOnly, bundleSha256 = bundleSha256,
            inventorySha256 = inventorySha256, manifestSha256 = manifestSha256, intentSha256 = intentSha256,
            journalHead = invocation.journalHead, artifactRoot = invocation.artifactRoot,
            phaseIntentPath = phaseIntentPath.toString(), phaseResultPath = phaseResultPath.toString())
        require(scope.generationId == request.generationId && scope.bundleSha256 == bundleSha256 &&
            scope.products.sha256 == inventorySha256 && scope.manifest.sha256 == manifestSha256 &&
            scope.artifactRoot == invocation.artifactRoot && scope.journalHeadSha256 == request.journalHead &&
            invocation.stagedOnly == (scope.operation == "execute-staged"))
        val key = phaseKey(invocation)
        require(key !in phaseRequests)
        // phasePaths accepts this absolute sibling; it binds the phase stem and journal parent itself.
        val path = phaseIntentPath.resolveSibling(phaseIntentPath.fileName.toString().removeSuffix(".intent.json") + ".rss-request.json")
        val contents = json.encodeToString(request).encodeToByteArray()
        val mode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
        FileChannel.open(path, setOf(CREATE_NEW, WRITE, NOFOLLOW_LINKS), mode).use { file ->
            val buffer = ByteBuffer.wrap(contents)
            while (buffer.hasRemaining()) file.write(buffer)
            file.force(true)
        }
        FileChannel.open(path.parent, READ).use { it.force(true) }
        return ControlPin(path.toString(), ControlWire.sha(contents)).also { phaseRequests[key] = it }
    }
    override fun beginPhase(invocation: PhaseInvocation, phaseIntentPath: Path, phaseResultPath: Path,
        inventorySha256: String, manifestSha256: String, bundleSha256: String,
        intentSha256: String): RssQualificationPhaseClaim {
        val request = phaseRequest(invocation, phaseIntentPath, phaseResultPath, inventorySha256,
            manifestSha256, bundleSha256, intentSha256)
        val value = decode(client.request("RSS_PHASE_BEGIN", buildJsonObject { put("request", json.encodeToJsonElement(request)) }),
            ControlRssPhaseBegin.serializer())
        return RssQualificationPhaseClaim(value.trialId, value.generationId, ExecutionPhase.valueOf(value.phase),
            value.stagedOnly, value.bundleSha256, value.inventorySha256, value.manifestSha256,
            value.intentSha256, value.phaseClaimSha256)
    }
    override fun completePhase(invocation: PhaseInvocation, phaseIntentPath: Path, phaseResultPath: Path,
        phaseClaimSha256: String, resultSha256: String): RssQualificationPhaseCompletion {
        val request = requireNotNull(phaseRequests[phaseKey(invocation)])
        require(sha(Path.of(request.path)) == request.sha256 && sha(phaseResultPath) == resultSha256)
        val value = decode(client.request("RSS_PHASE_COMPLETE", buildJsonObject {
            put("request", json.encodeToJsonElement(request)); put("phaseClaimSha256", phaseClaimSha256)
            put("resultSha256", resultSha256)
        }), ControlRssPhaseFinish.serializer())
        return RssQualificationPhaseCompletion(value.trialId, value.generationId, ExecutionPhase.valueOf(value.phase),
            value.phaseClaimSha256, value.resultSha256)
    }
    override fun begin(invocation: CaseInvocation, caseDir: Path, intentSha256: String,
        contextSha256: String, bundleSha256: String, phaseClaimSha256: String): RssQualificationClaim {
        require(sha(caseDir.resolve("intent.json")) == intentSha256 && sha(caseDir.resolve("context.json")) == contextSha256 &&
            client.scope.bundleSha256 == bundleSha256)
        val payload = buildJsonObject { put("caseDirectory", caseDir.toString()); put("phaseClaimSha256", phaseClaimSha256) }
        val value = decode(client.request("RSS_CASE_BEGIN", payload), RssQualificationClaim.serializer())
        return value
    }
    override fun complete(invocation: CaseInvocation, caseDir: Path, claimSha256: String,
        phaseClaimSha256: String, resultSha256: String): RssQualificationCompletion {
        require(sha(caseDir.resolve("result.json")) == resultSha256)
        return decode(client.request("RSS_CASE_COMPLETE", buildJsonObject {
            put("caseDirectory", caseDir.toString()); put("claimSha256", claimSha256)
            put("phaseClaimSha256", phaseClaimSha256); put("resultSha256", resultSha256)
        }), RssQualificationCompletion.serializer())
    }
}

package net.datamancy.acceptance

import java.io.ByteArrayInputStream
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption.*
import java.nio.file.Path
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.Comparator
import java.util.concurrent.TimeUnit
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Source-only transport fixtures; no native service, socket, runner or generated approval receipt. */
class QualificationControlClientTest {
    private val json = ControlWire.json
    private val secret = ByteArray(32) { 0x0b }
    private val hash = "a".repeat(64)
    private val suite = "b".repeat(24)
    private val scope = ControlScope(1, suite, "q-012345abcdef", hash, "execute-qualified", hash,
        ControlPin("/private/products.json", hash), ControlPin("/private/manifest.json", hash),
        ControlPin("/private/binding.json", hash), "/private/history.jsonl", hash, "/private/artifacts", null)

    @Test fun `frozen public scope and ordered body include explicit nullable fields`() {
        assertEquals("""{"schemaVersion":1,"suiteId":"$suite","generationId":"q-012345abcdef","bundleSha256":"$hash","operation":"execute-qualified","controllerSha256":"$hash","products":{"path":"/private/products.json","sha256":"$hash"},"manifest":{"path":"/private/manifest.json","sha256":"$hash"},"binding":{"path":"/private/binding.json","sha256":"$hash"},"journalFile":"/private/history.jsonl","journalHeadSha256":"$hash","artifactRoot":"/private/artifacts","contexts":null}""",
            json.encodeToString(scope))
        val body = ControlRequestBody(1, suite, hash, 1, "HELLO", buildJsonObject { put("scopeSha256", hash) })
        assertEquals("""{"schemaVersion":1,"suiteId":"$suite","scopeSha256":"$hash","sequence":1,"operation":"HELLO","payload":{"scopeSha256":"$hash"}}""",
            json.encodeToString(body))
        assertEquals(setOf("body", "mac"), json.encodeToJsonElement(ControlEnvelope(
            ControlWire.canonical(json.encodeToString(body).encodeToByteArray()),
            ControlWire.mac(secret, "request\n", json.encodeToString(body).encodeToByteArray()))).jsonObject.keys)
    }

    @Test fun `HMAC is full strength domain separated constant time compared`() {
        val raw = """{"schemaVersion":1,"suiteId":"$suite","scopeSha256":"$hash","sequence":1,"operation":"HELLO","payload":{"scopeSha256":"$hash"}}""".encodeToByteArray()
        val independent = Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(secret, "HmacSHA256"))
        }.doFinal("request\n".encodeToByteArray() + raw).joinToString("") { "%02x".format(it) }
        assertEquals(independent, ControlWire.mac(secret, "request\n", raw))
        assertTrue(ControlWire.checkedMac(independent, ControlWire.mac(secret, "request\n", raw)))
        assertFalse(ControlWire.checkedMac(independent, ControlWire.mac(secret, "response\n", raw)))
        assertFalse(ControlWire.checkedMac(independent, independent.uppercase()))
        assertFalse(ControlWire.checkedMac(independent, "f".repeat(64)))
    }

    @Test fun `response binding refuses wrong scope sequence opcode MAC and unknown fields`() {
        val request = ControlRequestBody(1, suite, hash, 1, "HELLO", buildJsonObject { put("scopeSha256", hash) })
        fun signed(reply: ControlReplyBody): ByteArray {
            val body = json.encodeToString(reply).encodeToByteArray()
            return json.encodeToString(ControlEnvelope(ControlWire.canonical(body),
                ControlWire.mac(secret, "response\n", body))).encodeToByteArray()
        }
        val good = ControlReplyBody(1, suite, hash, 1, "HELLO", "OK",
            buildJsonObject { put("scopeSha256", hash) }, null)
        assertEquals(good.payload, ControlWire.reply(signed(good), secret, request))
        listOf(good.copy(suiteId = "c".repeat(24)), good.copy(scopeSha256 = "b".repeat(64)),
            good.copy(sequence = 2), good.copy(operation = "RSS_CASE_BEGIN"),
            good.copy(status = "REFUSED", payload = null, errorCode = "INVALID"),
            good.copy(errorCode = "PRIVATE_INTERNAL_MESSAGE"), good.copy(status = "SUCCESS"))
            .forEach { assertFailsWith<Exception> { ControlWire.reply(signed(it), secret, request) } }
        assertFailsWith<Exception> { ControlWire.reply(signed(good), ByteArray(32), request) }
        val extras = String(signed(good)).replace("\"status\":\"OK\"", "\"extra\":1,\"status\":\"OK\"")
        assertFailsWith<Exception> { ControlWire.reply(extras.encodeToByteArray(), secret, request) }
    }

    @Test fun `duplicate keys malformed UTF8 or changed ordering are not canonical protocol frames`() {
        listOf("""{"x":1,"x":2}""", """{ "x":1}""", """{"x":1,"y":2} \n""").forEach { raw ->
            assertFailsWith<Exception> { ControlWire.canonical(raw.encodeToByteArray()) }
        }
        assertFailsWith<Exception> { ControlWire.canonical(byteArrayOf(0xc3.toByte(), 0x28)) }
        assertFailsWith<Exception> { json.decodeFromString<ControlReplyBody>(
            """{"schemaVersion":1,"suiteId":"$suite","scopeSha256":"$hash","sequence":1,"operation":"HELLO","status":"OK","payload":{},"errorCode":null,"extra":1}""") }
    }

    @Test fun `phase intent is in journal parent even when artifact parent differs`() {
        val separated = scope.copy(journalFile = "/private/history/journal.jsonl",
            artifactRoot = "/private/elsewhere/acceptance-artifacts")
        assertEquals(Path.of("/private/history/phase-trial-install.intent.json"),
            ControlWire.phaseIntentPath(separated, "trial", ExecutionPhase.INSTALL))
        assertEquals(Path.of("/private/history/staged-trial-restore.intent.json"),
            ControlWire.phaseIntentPath(separated.copy(operation = "execute-staged"), "trial", ExecutionPhase.RESTORE))
    }

    @Test fun `complete bootstrap frame never waits for EOF or reads beyond bounded contents`() {
        val value = ControlBootstrap(1, suite, hash, scope, "/private/c.sock",
            "AQ==", 3000)
        val contents = json.encodeToString(value).encodeToByteArray()
        val frame = ByteBuffer.allocate(contents.size + 4).order(ByteOrder.BIG_ENDIAN)
            .putInt(contents.size).put(contents).array()
        val input = object : ByteArrayInputStream(frame) {
            override fun read(): Int = error("Unbounded trailing EOF read forbidden")
        }
        assertEquals(value, QualificationControlClient.bootstrap(input, System.nanoTime()))
        assertEquals(0, input.available())
        val trailing = ByteArrayInputStream(frame + byteArrayOf(1))
        assertFailsWith<Exception> { QualificationControlClient.bootstrap(trailing, System.nanoTime()) }
    }

    @Test fun `admission time consumed before decoding cannot extend remaining budget`() {
        val start = System.nanoTime()
        val deadline = ControlWire.admissionDeadline(start, 50)
        for (step in 1..100) ControlWire.requireBefore(deadline, start + TimeUnit.MICROSECONDS.toNanos(step.toLong()))
        assertFailsWith<Exception> { ControlWire.requireBefore(deadline, start + TimeUnit.MILLISECONDS.toNanos(51)) }
        val framed = byteArrayOf(0, 0, 0, 2, '{'.code.toByte(), '}'.code.toByte())
        assertFailsWith<Exception> {
            QualificationControlClient.bootstrap(ByteArrayInputStream(framed), start - TimeUnit.SECONDS.toNanos(11))
        }
    }

    @Test fun `missing truncated and oversize private bootstrap refuse without opening a socket`() {
        val tracked = object : ByteArrayInputStream(byteArrayOf()) {
            var closed = false
            override fun close() { closed = true; super.close() }
        }
        assertFailsWith<Exception> { QualificationControlClient.open("execute-qualified", List(6) { "x" }, tracked) }
        assertTrue(tracked.closed)
        assertFailsWith<Exception> { QualificationControlClient.open("execute-qualified", List(6) { "x" }, ByteArrayInputStream(byteArrayOf())) }
        val oversize = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(16385).array()
        assertFailsWith<Exception> { QualificationControlClient.open("execute-qualified", List(6) { "x" }, ByteArrayInputStream(oversize)) }
        val truncated = ByteBuffer.allocate(6).order(ByteOrder.BIG_ENDIAN).putInt(5).put('x'.code.toByte()).put('y'.code.toByte()).array()
        assertFailsWith<Exception> { QualificationControlClient.open("execute-qualified", List(6) { "x" }, ByteArrayInputStream(truncated)) }
    }

    @Test fun `gate-only copies resolve exactly inside owned case, never an arbitrary host path`() {
        val root = Files.createTempDirectory("owner-proof-fixture-")
        try {
            Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"))
            val dir = Files.createDirectory(root.resolve("owner-proofs"))
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"))
            val proof = dir.resolve("ingress-intent.json")
            Files.writeString(proof, "original nonsecret native intent bytes")
            Files.setPosixFilePermissions(proof, PosixFilePermissions.fromString("rw-------"))
            val relative = ControlPin("owner-proofs/ingress-intent.json", ControlWire.sha(Files.readAllBytes(proof)))
            ControlWire.gateProof(root, relative, "ingress-intent")
            assertFailsWith<Exception> {
                ControlWire.gateProof(root, relative.copy(path = proof.toString()), "ingress-intent")
            }
            assertFailsWith<Exception> {
                ControlWire.gateProof(root, relative.copy(sha256 = hash), "ingress-intent")
            }
        } finally { Files.walk(root).use { files -> files.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }

    @Test fun `bounded host pipe capture poisons overflow instead of writing an unbounded log`() {
        val root = Files.createTempDirectory("host-output-fixture-")
        try {
            val log = root.resolve("runner.log")
            FileChannel.open(log, CREATE_NEW, WRITE).use { channel ->
                val capture = HostRunnerOutput(ByteArrayInputStream("12345".encodeToByteArray()),
                    channel, System.nanoTime() + TimeUnit.MINUTES.toNanos(1), maximum = 4)
                assertFailsWith<Exception> { capture.pump() }
                assertFailsWith<Exception> { capture.pump() }
                assertEquals(0, Files.size(log))
            }
        } finally { Files.walk(root).use { files -> files.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }

    @Test fun `two cases retain separate native sequence and exact spool request hash`() {
        val root = Files.createTempDirectory("case-spool-fixture-")
        try {
            val fake = object : QualificationCaseRuntime {
                override fun prepare(caseDir: Path, case: FunctionalCase, invocationId: String, proposed: ControlPin): ControlCasePrepared =
                    error("unrequested")
                override fun start(invocation: CaseInvocation, caseDir: Path): ControlCaseStarted = error("unrequested")
                override fun await(invocation: CaseInvocation, caseDir: Path): ControlCaseAwaited = error("unrequested")
                override fun fence(invocation: CaseInvocation, caseDir: Path): ControlCaseFenced = error("unrequested")
                override fun native(caseDir: Path, family: String, request: ControlPin,
                    progress: () -> Unit): ControlCaseNativeReply {
                    progress() // Host capture keeps draining during a synchronous CASE_NATIVE wait.
                    assertEquals(ControlWire.pin(Path.of(request.path)), request)
                    return ControlCaseNativeReply(json.decodeFromString<ControlNativeSpoolRequest>(
                        Files.readString(Path.of(request.path))).invocationId, family, request.sha256,
                        buildJsonObject { put("originalSyntheticFixture", true) })
                }
            }
            val binding = ExecutionBinding("trial", "q-012345abcdef", ExecutionPhase.INSTALL,
                CandidateIdentity(hash, hash, hash, hash, hash))
            for (index in 1..2) {
                val dir = Files.createDirectory(root.resolve("case-$index"))
                Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"))
                val invocation = CaseInvocation("case-01234567-89ab-cdef-0123-456789abcde$index", binding,
                    "alloy", Surface.HEADLESS, hash, hash, hash, setOf("original"))
                val spool = CaseNativeSpool(dir, invocation, fake, System.nanoTime() + TimeUnit.MINUTES.toNanos(1))
                val source = ControlNativeSpoolRequest(1, invocation.invocationId, 1, "OBSERVABILITY",
                    buildJsonObject { put("action", "READ_ONLY") })
                val path = dir.resolve("control-requests/00000001.json")
                Files.writeString(path, json.encodeToString(source))
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
                assertFalse(spool.serviceOne()) // An existing but incomplete JSON is not published.
                assertFailsWith<Exception> { spool.requireDrained() }
                val marker = dir.resolve("control-requests/00000001.ready")
                Files.write(marker, byteArrayOf())
                Files.setPosixFilePermissions(marker, PosixFilePermissions.fromString("rw-------"))
                assertFailsWith<Exception> { spool.serviceOne(alive = { false }) }
                var pumpCount = 0
                assertTrue(spool.serviceOne(progress = { pumpCount++ }))
                assertTrue(pumpCount >= 2)
                val responseJson = dir.resolve("control-results/00000001.json")
                assertTrue(Files.isRegularFile(responseJson)) // Python helper consumes THIS literal basename.
                assertFalse(Files.exists(dir.resolve("control-results/00000001")))
                val result = json.decodeFromString<ControlNativeSpoolResult>(Files.readString(responseJson))
                assertEquals(ControlWire.pin(path).sha256, result.requestSha256)
                assertEquals(invocation.invocationId, result.invocationId)
                assertEquals(0, Files.size(dir.resolve("control-results/00000001.ready")))
                assertFalse(spool.serviceOne())
                spool.requireDrained()
                val outOfOrder = dir.resolve("control-requests/00000003.json")
                Files.writeString(outOfOrder, "{}")
                Files.setPosixFilePermissions(outOfOrder, PosixFilePermissions.fromString("rw-------"))
                assertFailsWith<Exception> { spool.requireDrained() } // Census sees future names, not just next.
            }
        } finally {
            Files.walk(root).use { files -> files.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }

    @Test fun `lost native acknowledgement poisons the original sequence without a second actor call`() {
        val root = Files.createTempDirectory("native-poison-fixture-")
        try {
            val dir = Files.createDirectory(root.resolve("case"))
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"))
            val invocationId = "case-01234567-89ab-cdef-0123-456789abcdef"
            val binding = ExecutionBinding("trial", "q-012345abcdef", ExecutionPhase.INSTALL,
                CandidateIdentity(hash, hash, hash, hash, hash))
            val invocation = CaseInvocation(invocationId, binding, "alloy", Surface.HEADLESS,
                hash, hash, hash, setOf("original"))
            var calls = 0
            val fake = object : QualificationCaseRuntime {
                override fun prepare(caseDir: Path, case: FunctionalCase, invocationId: String, proposed: ControlPin): ControlCasePrepared = error("unused")
                override fun start(invocation: CaseInvocation, caseDir: Path): ControlCaseStarted = error("unused")
                override fun await(invocation: CaseInvocation, caseDir: Path): ControlCaseAwaited = error("unused")
                override fun fence(invocation: CaseInvocation, caseDir: Path): ControlCaseFenced = error("unused")
                override fun native(caseDir: Path, family: String, request: ControlPin, progress: () -> Unit): ControlCaseNativeReply {
                    calls++
                    throw IllegalStateException("original acknowledgement lost")
                }
            }
            val spool = CaseNativeSpool(dir, invocation, fake, System.nanoTime() + TimeUnit.MINUTES.toNanos(1))
            val request = ControlNativeSpoolRequest(1, invocationId, 1, "OBSERVABILITY",
                buildJsonObject { put("action", "READ") })
            val path = dir.resolve("control-requests/00000001.json")
            Files.writeString(path, json.encodeToString(request))
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
            val ready = dir.resolve("control-requests/00000001.ready")
            Files.write(ready, byteArrayOf())
            Files.setPosixFilePermissions(ready, PosixFilePermissions.fromString("rw-------"))
            assertFailsWith<Exception> { spool.serviceOne() }
            assertFailsWith<Exception> { spool.serviceOne() }
            assertEquals(1, calls)
            assertFalse(Files.exists(dir.resolve("control-results/00000001.ready")))
        } finally { Files.walk(root).use { files -> files.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }

    @Test fun `C2 lifecycle and native spool have fixed ordered fields`() {
        val pin = ControlPin("/case/context.proposed.json", hash)
        val prepare = ControlCasePrepare("/case", "case-01234567-89ab-cdef-0123-456789abcdef",
            "seafile--workflow--headless--native", pin)
        assertEquals("""{"caseDirectory":"/case","invocationId":"case-01234567-89ab-cdef-0123-456789abcdef","evidenceKey":"seafile--workflow--headless--native","proposedContext":{"path":"/case/context.proposed.json","sha256":"$hash"}}""",
            json.encodeToString(prepare))
        val started = ControlCaseStarted(prepare.invocationId, "QCLIENT_RUNNER",
            ControlClientNative(hash, 342, 9876, "10.2.3.4", hash))
        assertEquals(started, json.decodeFromString<ControlCaseStarted>(json.encodeToString(started)))
        assertEquals(setOf("invocationId", "mode", "client"), json.encodeToJsonElement(started).jsonObject.keys)
        val native = ControlNativeSpoolRequest(1, prepare.invocationId, 1, "OPENSEARCH",
            buildJsonObject { put("action", "DOCUMENT") })
        assertEquals(setOf("schemaVersion", "invocationId", "sequence", "family", "request"),
            json.encodeToJsonElement(native).jsonObject.keys)
        val gate = ControlCaseGate(2, prepare.invocationId, "QCLIENT_RUNNER", hash, hash,
            started.client, pin, null, pin)
        assertEquals(setOf("schemaVersion", "invocationId", "mode", "caseIntentSha256", "contextSha256",
            "client", "ingress", "sourceStopped", "privateReadiness"), json.encodeToJsonElement(gate).jsonObject.keys)
        assertEquals(gate, json.decodeFromString<ControlCaseGate>(json.encodeToString(gate)))
        val closure = ControlCaseFenced(prepare.invocationId, pin, pin)
        assertEquals(closure, json.decodeFromString<ControlCaseFenced>(json.encodeToString(closure)))
    }

    @Test fun `native and RSS mirror receipt fields exactly without a synthetic authority flag`() {
        val candidate = CandidateIdentity(hash, hash, hash, hash, hash)
        val native = ControlNativeClaim("case-01234567-89ab-cdef-0123-456789abcdef", "q-012345abcdef",
            "alloy", "trial", candidate, hash, "q-012345abcdef-alloy", hash,
            ExecutionPhase.INSTALL, hash, hash, hash)
        assertEquals(native, json.decodeFromString<ControlNativeClaim>(json.encodeToString(native)))
        assertEquals(setOf("invocationId", "generationId", "serviceId", "trialId", "candidate",
            "manifestSha256", "targetMemberName", "targetFingerprint", "phase", "caseIntentSha256",
            "contextSha256", "claimSha256"), json.encodeToJsonElement(native).jsonObject.keys)
        val rss = ControlRssPhaseBegin("trial", "q-012345abcdef", "INSTALL", false, hash, hash,
            hash, hash, hash)
        assertEquals(rss, json.decodeFromString<ControlRssPhaseBegin>(json.encodeToString(rss)))
        assertEquals(setOf("trialId", "generationId", "phase", "stagedOnly", "bundleSha256",
            "inventorySha256", "manifestSha256", "intentSha256", "phaseClaimSha256"),
            json.encodeToJsonElement(rss).jsonObject.keys)
    }
}

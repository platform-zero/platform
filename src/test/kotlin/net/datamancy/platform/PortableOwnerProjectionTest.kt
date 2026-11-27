package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.ServerSocketChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit
import jdk.net.ExtendedSocketOptions
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Selection is pure: do not acquire owner authority or start the selected runtime. */
class PortableOwnerProjectionTest {
    private val install = listOf("authorization-denial", "ordinary-boot-sealed", "recovery-unseal-binding",
        "root-retirement", "scoped-access", "threshold-unseal")
    private val definition = buildJsonObject {
        put("serviceId", "openbao"); put("journey", "workflow"); put("surface", "HEADLESS"); put("variant", "NATIVE")
        put("runner", "scripts/qualified-runner.py"); put("adapter", "runners/openbao-native.py")
        putJsonArray("runnerFiles") { add("runners/openbao_infra.py"); add("runners/portable_site.py") }
        putJsonArray("implementedPhases") { add("INSTALL"); add("RESTORE") }
        putJsonArray("assertions") { install.forEach { add(it) } }
        putJsonArray("restoreAssertions") {
            (install + listOf("source-oracle-readback", "restore-isolation", "bootstrap-not-replayed")).forEach { add(it) }
        }
    }

    private fun suite(vararg cases: JsonObject) = buildJsonObject {
        put("schemaVersion", 2); put("cases", JsonArray(cases.toList()))
    }.toString().encodeToByteArray()

    @Test fun exactPortableOwnerSelectorKeepsInternalBaoTransport() {
        QualificationPortableCases.requireSuite(suite(definition), "INSTALL")
        assertNull(QualificationPortableCases.requireDefinition(definition, "INSTALL"))
        assertEquals("https://bao:8200", QualificationPortableCases.requireDefinition(
            JsonObject(definition + ("url" to JsonPrimitive("https://bao:8200"))), "RESTORE"))
    }

    @Test fun engineeringSelectsOneExactAdapterFromFullPinnedDefinitionWithoutPromotingCoverage() {
        val withdrawn = JsonObject(definition + ("implementedPhases" to JsonArray(emptyList())))
        val neighbor = JsonObject(definition + ("serviceId" to JsonPrimitive("keykeeper")))
        val full = suite(withdrawn, neighbor)
        QualificationPortableCases.requireSuite(full, "INSTALL", oneCaseAction = true)
        QualificationPortableCases.requireSuite(full, "RESTORE", oneCaseAction = true)
        assertFails { QualificationPortableCases.requireSuite(full, "INSTALL") }
        assertFails { QualificationPortableCases.requireSuite(suite(withdrawn), "INSTALL") }
        assertFails { QualificationPortableCases.requireSuite(suite(withdrawn, withdrawn), "INSTALL", oneCaseAction = true) }
        assertFails { QualificationPortableCases.requireSuite(suite(neighbor), "INSTALL", oneCaseAction = true) }
        val changed = JsonObject(withdrawn + ("assertions" to JsonArray(emptyList())))
        assertFails { QualificationPortableCases.requireSuite(suite(changed, neighbor), "INSTALL", oneCaseAction = true) }
    }

    @Test fun refusesUnsupportedAdaptersAndUnimplementedPhasesBeforeAdmission() {
        assertFails { QualificationPortableCases.requireSuite(suite(definition, definition), "INSTALL") }
        for ((field, value) in listOf(
            "url" to JsonPrimitive("https://bao.cedar.example.test/"),
            "adapter" to JsonPrimitive("runners/keykeeper-native.py"),
            "implementedPhases" to JsonArray(listOf(JsonPrimitive("INSTALL"))),
            "runnerFiles" to JsonArray(listOf(JsonPrimitive("runners/openbao_infra.py"))),
            "restoreAssertions" to JsonArray(install.map { JsonPrimitive(it) })
        )) assertFails {
            QualificationPortableCases.requireSuite(suite(JsonObject(definition + (field to value))), "RESTORE")
        }
    }
}

/** Test classpath only. A typed wire peer, NOT a simulated retained owner or a qualification run.
 * The installed command accepts exactly the production arguments/bootstrap. The fixture has no
 * trial, installed definition or CASE handler, even if the peer sends a valid HELLO reply.
 */
internal object PortableInstalledAcceptanceConsumerCheck {
    private const val generation = "q-0123456789ab"
    private const val operation = "execute-portable-case"
    private val mode = PosixFilePermissions.fromString("rwx------")
    private val json = QualificationOwnerControl.json

    /** The joined harness supplies its pinned installed launcher and a new, short scratch path. */
    fun verify(launcher: Path, javaHome: Path, scratch: Path, siteId: String = "cedar") {
        require(siteId in setOf("cedar", "birch"))
        require(launcher.isAbsolute && launcher.toRealPath() == launcher && Files.isExecutable(launcher))
        require(javaHome.isAbsolute && javaHome.normalize() == javaHome && Files.isExecutable(javaHome.resolve("bin/java")))
        require(scratch.isAbsolute && scratch.normalize() == scratch && scratch.parent.toRealPath() == scratch.parent)
        ReleasePrivateFiles.directory(scratch.parent)
        Files.createDirectory(scratch, PosixFilePermissions.asFileAttribute(mode))
        for ((index, reply) in listOf("acknowledged", "refused", "bad-mac").withIndex()) {
            val run = Files.createDirectory(scratch.resolve(index.toString()), PosixFilePermissions.asFileAttribute(mode))
            exchange(launcher, javaHome, run, siteId, reply)
        }
    }

    private fun exchange(launcher: Path, javaHome: Path, run: Path, siteId: String, reply: String) {
        fun dir(path: Path): Path = Files.createDirectory(path, PosixFilePermissions.asFileAttribute(mode))
        fun pin(path: Path, bytes: ByteArray): ActivationInput {
            ReleasePrivateFiles.save(path, bytes)
            return ActivationInput(path.toString(), ReleaseLocks.sha256(bytes))
        }
        fun pinJson(path: Path, value: JsonObject) = pin(path, value.toString().encodeToByteArray())
        val hash = "a".repeat(64)
        val controller = "b".repeat(64)
        val ownerController = "c".repeat(64) // Separate from the Acceptance executable identity in BEGIN.
        val domain = "$siteId.example.test"
        val endpoint = dir(dir(run.resolve("r")).resolve("$generation-v2")).resolve("owner.sock")
        require(endpoint.toString().encodeToByteArray().size <= 107) { "Joined test needs short private scratch" }
        val evidence = dir(dir(dir(run.resolve("releases")).resolve(generation)).resolve("qualification-evidence"))
        val artifacts = evidence.resolve("never-created")
        val products = pinJson(run.resolve("products.json"), buildJsonObject {})
        val manifest = pinJson(dir(run.resolve("cases")).resolve("manifest.json"), buildJsonObject {})
        val contexts = pinJson(run.resolve("contexts.json"), buildJsonObject {
            put(QualificationPortableCases.OPENBAO, buildJsonObject { put("recipe", NativeBaoPrincipalCandidate.RECIPE) })
        })
        val journal = pin(run.resolve("no-trial.jsonl"), "No qualification trial in this transport test\n".encodeToByteArray())
        val projection = PortableAcceptanceProjection(siteId = siteId, generation = generation,
            candidateSha256 = hash, controllerSha256 = ownerController, suiteSha256 = hash, sitePolicySha256 = hash,
            privateDomain = domain, issuer = "https://auth.$domain/realms/p0v3",
            hosts = mapOf("auth" to "auth.$domain"), controlSocket = endpoint.toString(),
            evidenceRoot = evidence.toString())
        val site = pin(run.resolve("portable-site.json"), json.encodeToString(projection).encodeToByteArray())
        val binding = pinJson(run.resolve("binding.json"), buildJsonObject {
            put("trialId", "transport-test"); put("generationId", generation); put("phase", "INSTALL")
            put("candidate", buildJsonObject {
                for (field in listOf("implementationSha256", "artifactsSha256", "configurationSha256",
                    "acceptanceSha256", "sitePolicySha256")) put(field, hash)
            })
            put("portableSite", buildJsonObject {
                put("pin", json.encodeToJsonElement(site)); put("siteId", siteId)
                put("candidateSha256", hash); put("suiteSha256", hash); put("controllerSha256", ownerController)
            })
        })
        val invocation = ReleaseAcceptanceInvocation(controller, products, manifest, binding, journal.path, hash,
            artifacts.toString(), contexts)
        val scope = QualificationControlScope(suiteId = QualificationOwnerControl.suiteId(invocation, operation),
            generationId = generation, bundleSha256 = hash, operation = operation, controllerSha256 = controller,
            products = products, manifest = manifest, binding = binding, journalFile = journal.path, journalHeadSha256 = hash,
            artifactRoot = artifacts.toString(), contexts = contexts, portableSite = site)
        val scopeHash = ReleaseLocks.sha256(json.encodeToString(scope).encodeToByteArray())
        val secret = ByteArray(32).also(SecureRandom()::nextBytes)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15)
        fun tick() {
            check(System.nanoTime() < deadline) { "Installed Acceptance transport test timed out" }
            Thread.sleep(5)
        }
        fun frame(payload: ByteArray) = ByteBuffer.allocate(4 + payload.size).apply {
            putInt(payload.size); put(payload); flip()
        }
        val bootstrap = QualificationControlBootstrap(suiteId = scope.suiteId, scopeSha256 = scopeHash,
            scope = scope, socketPath = endpoint.toString(), capabilityBase64 = Base64.getEncoder().encodeToString(secret),
            remainingMillis = 12_000L)
        val pipe = frame(json.encodeToString(bootstrap).encodeToByteArray())
        QualificationOwnerControl.boundedBootstrap(pipe.remaining())
        try {
            ServerSocketChannel.open(StandardProtocolFamily.UNIX).use { server ->
                server.bind(UnixDomainSocketAddress.of(endpoint))
                Files.setPosixFilePermissions(endpoint, PosixFilePermissions.fromString("rw-------"))
                server.configureBlocking(false)
                val stdout = run.resolve("child.stdout")
                val stderr = run.resolve("child.stderr")
                val process = ProcessBuilder(launcher.toString(), operation, products.path, manifest.path, binding.path,
                    journal.path, hash, artifacts.toString(), contexts.path).directory(run.toFile())
                    .redirectOutput(stdout.toFile()).redirectError(stderr.toFile()).apply {
                        environment().apply {
                            clear(); put("PATH", "/usr/bin:/bin"); put("JAVA_HOME", javaHome.toString())
                            put("HOME", run.toString()); put("TMPDIR", run.toString()); put("JAVA_OPTS", "-Xms16m -Xmx256m")
                            put("P0V3_QUALIFICATION_CONTROL", "1") // Existing production owner launch contract.
                        }
                    }.start()
                try {
                    process.outputStream.use { it.write(pipe.array()) }
                    var accepted = server.accept()
                    while (accepted == null) {
                        check(process.isAlive) { "Installed Acceptance exited before HELLO" }
                        tick()
                        accepted = server.accept()
                    }
                    requireNotNull(accepted).use { peer ->
                        peer.configureBlocking(false)
                        QualificationOwnerControl.requirePeer(process.pid(),
                            peer.getOption(ExtendedSocketOptions.SO_PEERCRED).user().name, UnixSystem().username)
                        fun read(buffer: ByteBuffer) {
                            while (buffer.hasRemaining()) {
                                val bytes = peer.read(buffer)
                                check(bytes >= 0) { "EOF before HELLO" }
                                if (bytes == 0) tick()
                            }
                            buffer.flip()
                        }
                        val header = ByteBuffer.allocate(4).also(::read)
                        val length = header.int
                        require(length in 1..65536)
                        val request = QualificationOwnerControl.canonicalRequest(ByteBuffer.allocate(length).also(::read).array())
                        val payload = buildJsonObject { put("scopeSha256", scopeHash) }
                        assertEquals(QualificationControlRequestBody(suiteId = scope.suiteId, scopeSha256 = scopeHash,
                            sequence = 1, operation = "HELLO", payload = payload), request.body)
                        assertEquals(QualificationOwnerControl.mac(secret, "request", json.encodeToString(request.body).encodeToByteArray()),
                            request.mac)
                        val body = QualificationControlReplyBody(suiteId = scope.suiteId, scopeSha256 = scopeHash,
                            sequence = 1, operation = "HELLO", status = if (reply == "refused") "REFUSED" else "OK",
                            payload = if (reply == "refused") null else payload, errorCode = if (reply == "refused") "UNCERTAIN" else null)
                        val mac = QualificationOwnerControl.mac(secret, "response", json.encodeToString(body).encodeToByteArray())
                        val signature = if (reply == "bad-mac") (if (mac[0] == '0') "1" else "0") + mac.drop(1) else mac
                        val response = frame(json.encodeToString(QualificationControlReply(body, signature)).encodeToByteArray())
                        while (response.hasRemaining()) { if (peer.write(response) == 0) tick() }
                        val next = ByteBuffer.allocate(1)
                        var bytes = peer.read(next)
                        while (bytes == 0) { tick(); bytes = peer.read(next) }
                        assertEquals(-1, bytes, "No second request (including CASE) is allowed in this fixture")
                    }
                    while (process.isAlive) tick()
                    assertEquals(1, process.exitValue())
                    server.accept()?.use { error("Unexpected reconnect or replay") }
                    assertTrue(Files.readString(stdout).isEmpty())
                    assertEquals("Selected portable case refused; no qualification result", Files.readString(stderr).trim())
                    assertFalse(Files.exists(artifacts, NOFOLLOW_LINKS))
                    assertEquals(journal.sha256, ReleaseLocks.sha256(Files.readAllBytes(Path.of(journal.path))))
                    Files.list(evidence).use { assertEquals(0L, it.count()) }
                } finally {
                    if (process.isAlive) {
                        process.destroyForcibly()
                        check(process.waitFor(3, TimeUnit.SECONDS)) { "Detached Acceptance child did not stop" }
                    }
                }
            }
        } finally {
            secret.fill(0)
            pipe.array().fill(0)
        }
    }
}

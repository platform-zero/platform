package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Unit-only private source fixtures. No owner service, TLS socket or native inspection is run. */
class QualificationMailSogoCaseInputsTest {
    private val source = "q-111111111111"
    private val target = "q-222222222222"
    private val candidate = "a".repeat(64)
    private fun directory(prefix: String): Path = Files.createTempDirectory(prefix,
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
    private fun child(parent: Path, name: String): Path = Files.createDirectory(parent.resolve(name),
        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
    private fun save(path: Path, bytes: ByteArray) { ReleasePrivateFiles.save(path, bytes) }
    private fun bytes(value: JsonObject) = value.toString().encodeToByteArray()
    private fun binding(phase: String = "INSTALL") = buildJsonObject {
        put("trialId", "trial-original"); put("generationId", source); put("phase", phase)
        putJsonObject("candidate") { put("implementationSha256", candidate) }
    }
    private fun completed(root: Path, key: String, oracle: ByteArray,
        extra: Map<String, ByteArray> = emptyMap()): QualificationMailSogoCaseInputs.OriginalCase {
        val dir = child(root, key)
        val owner = child(dir, "owner-proofs")
        val publicOracle = oracle + byteArrayOf('\n'.code.toByte())
        save(dir.resolve("oracle.json"), publicOracle)
        val obs = buildJsonObject {
            put("schemaVersion", 2); put("invocationId", "case-source")
            put("serviceId", key.substringBefore("--")); put("surface", "HEADLESS")
            put("variant", "NATIVE"); put("phase", "INSTALL"); put("generationId", source)
            putJsonObject("artifacts") { put("oracle.json", ReleaseLocks.sha256(publicOracle)) }
        }
        save(dir.resolve("native-result.json"), bytes(obs))
        for ((name, value) in extra) save(if (name.startsWith("owner-proofs/")) owner.resolve(name.removePrefix("owner-proofs/"))
            else dir.resolve(name), value)
        val intent = buildJsonObject {
            put("invocationId", "case-source"); put("serviceId", key.substringBefore("--"))
            put("journey", "workflow"); put("surface", "HEADLESS"); put("variant", "NATIVE")
            put("binding", binding())
        }
        save(dir.resolve("intent.json"), bytes(intent))
        val artifacts = buildJsonObject {
            put("oracle.json", ReleaseLocks.sha256(publicOracle))
            extra["sogo-original-attachment.bin"]?.let { put("sogo-original-attachment.bin", ReleaseLocks.sha256(it)) }
        }
        val result = buildJsonObject {
            put("invocation", intent); put("passed", true); put("finished", true); put("exitCode", 0)
            put("observationSha256", ReleaseLocks.sha256(bytes(obs))); put("artifactHashes", artifacts)
        }
        save(dir.resolve("result.json"), bytes(result))
        return QualificationMailSogoCaseInputs.completed(root, key, binding())
    }

    @Test fun `mail original must be same completed case oracle and remains host-absolute`(): Unit {
        val root = directory("mail-original-")
        val native = completed(root, "mailserver--workflow--headless--native", "{\"fixture\":1}".encodeToByteArray(),
            mapOf("owner-proofs/mail-original-oracle.json" to "{\"fixture\":1}".encodeToByteArray()))
        val targetDir = child(root, "mail-target")
        child(targetDir, "owner-proofs")
        val context = QualificationMailSogoCaseInputs.mailRestore(targetDir, native)
        assertEquals(targetDir.resolve("owner-proofs/mail-original-oracle.json").toString(),
            context.getValue("originalMailOracleFile").jsonPrimitive.content)
        assertTrue(Files.readAllBytes(native.dir.resolve("oracle.json")).contentEquals(
            Files.readAllBytes(Path.of(context.getValue("originalMailOracleFile").jsonPrimitive.content)) +
                byteArrayOf('\n'.code.toByte())))
        assertFailsWith<IllegalArgumentException> { QualificationMailSogoCaseInputs.completed(root,
            "mailserver--workflow--headless--native", binding("RESTORE")) }
        assertFailsWith<java.nio.file.FileAlreadyExistsException> {
            QualificationMailSogoCaseInputs.mailRestore(targetDir, native)
        }
        // Only mutate synthetic test-owned custody; the public oracle/result pins stay unchanged.
        val originalPrivate = native.dir.resolve("owner-proofs/mail-original-oracle.json")
        for ((index, wrong) in listOf("{\"fixture\":2}", "{\"fixture\":1} ",
            "{\"fixture\":1}\n", "{\"fixture\":1,\"fixture\":1}").withIndex()) {
            Files.write(originalPrivate, wrong.encodeToByteArray())
            val foreign = child(root, "foreign-mail-$index"); child(foreign, "owner-proofs")
            assertFailsWith<IllegalArgumentException> { QualificationMailSogoCaseInputs.mailRestore(foreign,native) }
        }
        Files.write(originalPrivate,"{\"fixture\":1}".encodeToByteArray())
        for ((index, wrong) in listOf("{\"fixture\":2}\n", "{\"fixture\":1}\n\n",
            "{\"fixture\":1} \n").withIndex()) {
            Files.write(native.dir.resolve("oracle.json"),wrong.encodeToByteArray())
            val wrongPublic = child(root, "foreign-mail-public-$index"); child(wrongPublic, "owner-proofs")
            assertFailsWith<IllegalArgumentException> {
                QualificationMailSogoCaseInputs.mailRestore(wrongPublic,native)
            }
            assertFailsWith<IllegalArgumentException> { QualificationMailSogoCaseInputs.completed(root,
                "mailserver--workflow--headless--native",binding()) }
        }
        val fresh = child(root, "new-mail-target"); child(fresh, "owner-proofs")
        val absent = QualificationMailSogoCaseInputs.mailInstall(fresh)
        assertFalse(Files.exists(Path.of(absent.getValue("originalMailOracleFile").jsonPrimitive.content)))
    }

    @Test fun `SOGo second case stages only real native oracle proof and attachment`(): Unit {
        val root = directory("sogo-original-")
        val attachment = ByteArray(4096) { 42 }
        val digest = ReleaseLocks.sha256(attachment)
        val draft = "original-draft-id"
        val draftSha = ReleaseLocks.sha256(draft.encodeToByteArray())
        val original = buildJsonObject {
            put("nonce", "0123456789ab"); put("browserDraftIdSha256", draftSha)
            put("originalAttachmentSha256", digest)
        }
        val proof = buildJsonObject {
            put("phase", "INSTALL"); put("nonce", "0123456789ab")
            put("draftId", draft); put("draftIdSha256", draftSha)
            put("originalAttachmentSha256", digest)
        }
        val originalWire = bytes(JsonObject(original.toSortedMap()))
        val proofWire = bytes(JsonObject(proof.toSortedMap()))
        val native = completed(root, "sogo--workflow--headless--native", originalWire, mapOf(
            "owner-proofs/sogo-original-oracle.json" to originalWire,
            "owner-proofs/sogo-original-browser-proof.json" to proofWire,
            "owner-proofs/sogo-original-attachment.bin" to attachment,
            "sogo-original-attachment.bin" to attachment))
        val targetDir = child(root, "sogo-web"); child(targetDir, "owner-proofs")
        val projected = QualificationMailSogoCaseInputs.sogoFromNative(targetDir, native)
        assertEquals("/case/owner-proofs/sogo-original-oracle.json",
            projected.getValue("originalSogoOracleFile").jsonPrimitive.content)
        assertEquals(digest, projected.getValue("originalMailAttachmentSha256").jsonPrimitive.content)
        assertFailsWith<java.nio.file.FileAlreadyExistsException> {
            QualificationMailSogoCaseInputs.sogoFromNative(targetDir, native)
        }
        // A substituted original draft proof cannot qualify a second browser case.
        val changed = buildJsonObject {
            put("phase", "INSTALL"); put("nonce", "0123456789ab")
            put("draftId", "foreign-draft-id"); put("draftIdSha256", draftSha)
            put("originalAttachmentSha256", digest)
        }
        Files.write(native.dir.resolve("owner-proofs/sogo-original-browser-proof.json"),bytes(changed))
        val foreign = child(root, "sogo-foreign-web"); child(foreign, "owner-proofs")
        assertFailsWith<IllegalArgumentException> { QualificationMailSogoCaseInputs.sogoFromNative(foreign,native) }
        val originalPrivate = native.dir.resolve("owner-proofs/sogo-original-oracle.json")
        for ((index, wrong) in listOf(originalWire + byteArrayOf(' '.code.toByte()),
            originalWire + byteArrayOf('\n'.code.toByte()),
            "{\"nonce\":\"0123456789ab\",\"nonce\":\"0123456789ab\"}".encodeToByteArray()).withIndex()) {
            Files.write(originalPrivate,wrong)
            val other = child(root,"sogo-wrong-wire-$index"); child(other,"owner-proofs")
            assertFailsWith<IllegalArgumentException> { QualificationMailSogoCaseInputs.sogoFromNative(other,native) }
        }
        val fresh = child(root, "sogo-install"); child(fresh, "owner-proofs")
        val install = QualificationMailSogoCaseInputs.sogoInstall(fresh, attachment)
        assertEquals(digest, install.getValue("originalMailAttachmentSha256").jsonPrimitive.content)
        assertFalse(Files.exists(fresh.resolve("owner-proofs/sogo-original-oracle.json")))
        assertFailsWith<java.nio.file.FileAlreadyExistsException> {
            QualificationMailSogoCaseInputs.sogoInstall(fresh, attachment)
        }
    }

    @Test fun `original native CID must actually be stopped with exact label and pid`(): Unit {
        val cid = "c".repeat(64); val fingerprint = "f".repeat(64)
        val deployment = "$source-v2"
        fun observed(id: String = cid, running: Boolean = false, pid: Int = 0,
            owner: String = deployment) = buildJsonObject {
            put("Id", id); put("Name", "/p0v3-live-$deployment-groupware")
            putJsonObject("State") { put("Running", running); put("Pid", pid) }
            putJsonObject("Config") { putJsonObject("Labels") {
                put("io.p0v3.private-deployment", owner)
                put("io.p0v3.runtime-fingerprint", fingerprint)
            } }
        }
        QualificationMailSogoCaseInputs.requireStoppedCid(observed(),cid,deployment,"groupware",fingerprint)
        for (changed in listOf(observed(id="b".repeat(64)), observed(running=true), observed(pid=1),
            observed(owner="$target-v2"))) assertFailsWith<IllegalArgumentException> {
            QualificationMailSogoCaseInputs.requireStoppedCid(changed,cid,deployment,"groupware",fingerprint)
        }
    }
}

package net.datamancy.platform

import kotlin.test.*
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

class MatrixControllerPayloadsTest {
    private val prefix = "controller/matrix/"
    private val fixed = setOf("descriptor.json", "original-client/media-key.intent.json",
        "original-client/media-key.hex", "original-client/media-key.result.json") +
        listOf("owner", "reader").flatMap { role ->
            listOf("intent.json", "receipt.json", "access.token", "refresh.token").map { "original-$role/$it" } +
                "sessions/$role/head.json"
        } + listOf("intent.json", "context.json", "result.json", "native-result.json",
            "oracle.json", "original-oracle.json", "observation.json").map { "original-case/$it" }
    private fun entries(role: String, n: Int) = (1..n).flatMap { i ->
        listOf("intent.json", "result.json", "access.token", "refresh.token").map {
            "sessions/$role/%06d.$it".format(i)
        }
    }
    private fun names(vararg extra: String) = (fixed + extra).map { prefix + it }.toSet()
    @Test fun `only flat bounded complete original Matrix partition is admitted`() {
        MatrixControllerPayloads.validateNames(emptySet())
        MatrixControllerPayloads.validateNames(names())
        MatrixControllerPayloads.validateNames((fixed + entries("owner", 34) + entries("reader", 1))
            .map { prefix + it }.toSet())
        MatrixControllerPayloads.validateNames((fixed + entries("owner", 128) + entries("reader", 128))
            .map { prefix + it }.toSet())
        assertFails { MatrixControllerPayloads.validateNames(names().minus(prefix + "original-case/original-oracle.json")) }
        assertFails { MatrixControllerPayloads.validateNames(names().minus(prefix + "original-case/observation.json")) }
        assertFails { MatrixControllerPayloads.validateNames(names("sessions/owner/000001.intent.json")) }
        assertFails { MatrixControllerPayloads.validateNames(names("sessions/owner/000002.result.json")) }
        assertFails { MatrixControllerPayloads.validateNames((fixed + entries("owner", 129)).map { prefix + it }.toSet()) }
        // A result filename is valid, but cannot be captured without the other journal entries.
        val partial = "sessions/reader/000001.result.json"
        assertTrue(MatrixControllerPayloads.allowed(prefix + partial))
        assertFails { MatrixControllerPayloads.validateNames(names(partial)) }
        for (unknown in listOf("sessions/owner/000001/access.token", "sessions/owner/head.lock",
            "sessions/owner/000000.intent.json", "sessions/reader/000129.result.json",
            "original-case/matrix-original-observation.json", "original-case/../result.json",
            "schedule/enabled.json", "original-owner/foreign.token")) {
            assertFalse(MatrixControllerPayloads.allowed(prefix + unknown))
            assertFails { MatrixControllerPayloads.validateNames(names(unknown)) }
        }
    }
    @Test fun `two capture heads are immutable content addressed and do not overwrite`() {
        val root = Files.createTempDirectory("matrix-head-snapshot-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        try {
            val first = "{\"globalSequence\":1}".encodeToByteArray()
            val next = "{\"globalSequence\":2}".encodeToByteArray()
            val one = MatrixControllerPayloads.snapshot(root, "owner-head", first)
            assertEquals(one, MatrixControllerPayloads.snapshot(root, "owner-head", first))
            val two = MatrixControllerPayloads.snapshot(root, "owner-head", next)
            assertNotEquals(one, two)
            assertContentEquals(first, Files.readAllBytes(one))
            assertContentEquals(next, Files.readAllBytes(two))
            assertFails { MatrixControllerPayloads.snapshot(root, "../other", first) }
            Files.writeString(one, "tampered")
            assertFails { MatrixControllerPayloads.snapshot(root, "owner-head", first) }
        } finally { Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }
    @Test fun `import retains only authenticated source bundle and manifest bytes without replay`() {
        val root = Files.createTempDirectory("matrix-import-source-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        fun dir(name: String) = Files.createDirectory(root.resolve(name),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
        fun save(path: java.nio.file.Path, bytes: ByteArray) {
            Files.createFile(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
            Files.write(path, bytes)
        }
        try {
            val extracted = dir("extracted")
            val target = dir("target")
            Files.createDirectory(extracted.resolve("source"),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            Files.createDirectory(target.resolve("matrix"),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            val bundle = GenerationBundle(GenerationRequest(id = "q-123456789abc",
                candidateSha256 = "a".repeat(64), members = emptyList(), diskReservationMiB = 1024), emptyList(), 0)
            val sourceBytes = Json.encodeToString(bundle).encodeToByteArray()
            val manifest = CapsuleManifest(id = "cap-123456789abc", generation = bundle.request.id,
                bundleSha256 = ReleaseLocks.sha256(sourceBytes), members = emptyList(),
                files = listOf(CapsuleFile("controller/matrix/descriptor.json", 1, "b".repeat(64))),
                controllerFiles = listOf("controller/matrix/descriptor.json"))
            val manifestBytes = Json.encodeToString(manifest).encodeToByteArray()
            save(extracted.resolve("source/bundle.json"), sourceBytes)
            save(extracted.resolve("manifest.json"), manifestBytes)
            val recovered = RecoveredGeneration(bundle, manifest, extracted,
                GenerationRecoveryCheck(bundle.request.id, manifest.id, manifest.bundleSha256, "", emptyList()))
            MatrixControllerPayloads.retainImportSource(recovered, target)
            assertContentEquals(sourceBytes, Files.readAllBytes(target.resolve("matrix/import-source-bundle.json")))
            assertContentEquals(manifestBytes, Files.readAllBytes(target.resolve("matrix/import-manifest.json")))
            assertFails { MatrixControllerPayloads.retainImportSource(recovered, target) }
        } finally { Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }
    @Test fun `capsule partition does not admit missing or extra manifest members`() {
        val present = names().sorted()
        val files = present.map { CapsuleFile(it, 42, "a".repeat(64)) }
        val manifest = CapsuleManifest(id = "cap-123456789abc", generation = "q-123456789abc",
            bundleSha256 = "b".repeat(64), members = emptyList(), files = files, controllerFiles = present)
        MatrixControllerPayloads.validate(manifest)
        assertFails { MatrixControllerPayloads.validate(manifest.copy(controllerFiles = present.drop(1))) }
        assertFails { MatrixControllerPayloads.validate(manifest.copy(files = files.drop(1))) }
        assertFails { MatrixControllerPayloads.validate(manifest.copy(files = files.map {
            if (it.name.endsWith("media-key.hex")) it.copy(bytes = 8193) else it
        })) }
        assertFails { MatrixControllerPayloads.validate(manifest.copy(files = files +
            CapsuleFile("controller/matrix/activation.permit", 1, "a".repeat(64)))) }
    }
}

package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Local encrypted artifact only. No installed-site authority, native STOP/READY,
 * runtime bundle, or portable Kopia provenance is produced by this fixture. */
internal object PortablePositiveRecoveryFixture {
    private val dirMode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
    private val fileMode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))

    data class Capture(val archive: Path, val key: Path, val source: Map<String, Path>,
        val manifest: CapsuleManifest, val verification: CapsuleVerification) {
        fun verifyArgs(bundleSha256: String = manifest.bundleSha256): List<String> = listOf(
            "release", "capsule-verify", archive.toString(), key.toString(), manifest.id, manifest.generation, bundleSha256)

        fun extractArgs(destination: Path): List<String> = listOf(
            "release", "capsule-extract", archive.toString(), key.toString(), manifest.id, manifest.generation,
            manifest.bundleSha256, destination.toString())
    }

    /** Caller owns a new private scratch directory. Never pass a release or custody root. */
    fun capture(scratch: Path): Capture {
        val sourceRoot = Files.createDirectory(scratch.resolve("fixture-source"), dirMode)
        val archive = Files.createDirectory(scratch.resolve("fixture-capture"), dirMode).resolve("state.cap")
        val key = Files.createDirectory(scratch.resolve("fixture-key"), dirMode).resolve("state.key")
        val config = "{\"format\":1,\"owner\":\"offline-fixture\"}\n".encodeToByteArray()
        val state = ByteArray(8193) { (it * 31).toByte() }
        fun write(name: String, bytes: ByteArray): Path = Files.createFile(sourceRoot.resolve(name), fileMode).also {
            Files.write(it, bytes)
        }
        val payloads = linkedMapOf("fixture/config.json" to write("config.json", config),
            "fixture/original.bin" to write("original.bin", state))
        val sourceId = "q-0123456789ab"
        // Capsule v1 requires a member descriptor. This declares the completed local file producer,
        // not a runtime journal or a substitute for original Quadlet evidence.
        val observation = FrozenRuntimeObservation("$sourceId-offline-fixture", ReleaseLocks.sha256(config),
            "offline-fixture-only", ReleaseLocks.sha256(state), emptySet(),
            listOf(RuntimeStatus("file-producer", "completed", 0)))
        val manifest = CapsuleManifest(id = "cap-123456789abc", generation = sourceId,
            bundleSha256 = ReleaseLocks.sha256(config + state), members = listOf(observation),
            files = RecoveryCapsule.describe(payloads))
        return Capture(archive, key, payloads, manifest, RecoveryCapsule.create(archive, key, manifest, payloads))
    }
}

class PortablePositiveRecoveryTest {
    @Test fun `authenticated local capture restores original bytes without reading source or minting runtime evidence`() {
        val root = Files.createTempDirectory("portable-capsule-positive-")
        try {
            val capture = PortablePositiveRecoveryFixture.capture(root)
            val (archive, key, source, manifest, verification) = capture
            val original = source.mapValues { (_, path) -> Files.readAllBytes(path) }
            assertTrue(verification.authenticated)
            assertFalse(verification.functionalRestoreVerified)
            assertEquals(verification, RecoveryCapsule.verify(archive, key, manifest.id, manifest.generation, manifest.bundleSha256))
            Files.writeString(source.getValue("fixture/config.json"), "changed after capture")
            Files.delete(source.getValue("fixture/original.bin"))

            val rejected = root.resolve("rejected")
            assertFailsWith<IllegalArgumentException> {
                RecoveryCapsule.extract(archive, key, manifest.id, "q-abcdef012345", manifest.bundleSha256, rejected) {
                    error("Wrong lineage must fail before extraction capacity is queried")
                }
            }
            assertFalse(Files.exists(rejected, NOFOLLOW_LINKS))

            val recovered = root.resolve("fixture-restored")
            // Substitute only the capacity observation for this bounded scratch extraction.
            assertEquals(manifest, RecoveryCapsule.extract(archive, key, manifest.id, manifest.generation,
                manifest.bundleSha256, recovered) { Long.MAX_VALUE })
            for ((name, bytes) in original) assertContentEquals(bytes, Files.readAllBytes(recovered.resolve(name)))
            assertEquals(manifest.files, RecoveryCapsule.describe(original.keys.associateWith(recovered::resolve)))
            assertEquals(verification, RecoveryCapsule.verify(archive, key, manifest.id, manifest.generation, manifest.bundleSha256))
        } finally {
            Files.walk(root).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
        }
    }
}

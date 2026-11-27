package net.datamancy.platform

import com.sun.security.auth.module.UnixSystem
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.io.TempDir
import kotlin.test.*

class QualificationControllerStageTest {
    @TempDir lateinit var temp: Path
    private val platform = QualificationControllerStage.PLATFORM
    private val acceptance = QualificationControllerStage.ACCEPTANCE
    private fun mode(path: Path, value: String) = Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(value))
    private fun source(application: String, variant: String = "1", name: String = "build"): Path {
        val root = Files.createDirectory(temp.resolve(name))
        Files.createDirectory(root.resolve("bin")); Files.createDirectory(root.resolve("lib"))
        Files.writeString(root.resolve("bin/$application"), "review-only fixture\n")
        Files.writeString(root.resolve("bin/$application.bat"), "review-only fixture\n")
        ZipOutputStream(Files.newOutputStream(root.resolve("lib/$application.jar"))).use {
            it.putNextEntry(ZipEntry("net/datamancy/${application.removePrefix("p0-v3-")}/MainKt.class"))
            it.write(variant.toByteArray()); it.closeEntry()
        }
        return root
    }
    private fun stageCli(application: String, source: Path, destination: Path): Pair<Int, List<String>> {
        val out = mutableListOf<String>()
        val result = runCommand(arrayOf("qualification", "stage-controller-review", application,
            source.toString(), destination.toString()), out::add, {})
        return result to out
    }

    @Test fun detachedOutputUsesActualInstalledVerifierFormat() {
        val source = source(acceptance)
        val destination = temp.resolve("review-stage")
        val (result, output) = stageCli(acceptance, source, destination)
        assertEquals(0, result)
        val read = Json.decodeFromString<QualificationControllerStage.Review>(output.single())
        assertFalse(read.installed); assertFalse(read.signatureVerified); assertFalse(read.qualificationEvidenceProduced)
        assertEquals(read, QualificationControllerStage.inspect(destination, acceptance))
        assertFalse(Files.exists(destination.resolve("controller.json")))
        assertFalse(Files.exists(destination.resolve(QualificationControllerStage.ENVELOPE)))
        assertFalse(Files.isExecutable(source.resolve("bin/$acceptance")))
        assertTrue(Files.isExecutable(destination.resolve("bin/$acceptance")))
        // Exercise the real verifier with the same prospective record on an offline
        // witness only; the command under test never seals or installs that record.
        val descriptor = PinnedBackupController.descriptor(read.files)
        val witness = destination.resolve("controller.json")
        Files.write(witness, descriptor); mode(witness, "rw-r--r--")
        PinnedBackupController.verifyDistribution(destination, read.unsignedTreeSha256, acceptance, UnixSystem().uid)
        assertFails { QualificationControllerStage.inspect(destination, acceptance) }
        Files.writeString(destination.resolve("bin/$acceptance.bat"), "modified")
        assertFails { PinnedBackupController.verifyDistribution(destination, read.unsignedTreeSha256, acceptance, UnixSystem().uid) }
    }

    @Test fun differentPlatformJarCannotBeCalledCompatible() {
        val stale = source(platform, "1")
        val actual = source(platform, "2", "current-source").resolve("lib/$platform.jar")
        val destination = temp.resolve("review-stage")
        assertFails { QualificationControllerStage.stage(stale, destination, platform, actual) }
        assertFalse(Files.exists(destination))
        val fresh = QualificationControllerStage.stage(actual.parent.parent, destination, platform, actual)
        assertEquals(fresh, QualificationControllerStage.inspect(destination, platform, actual))
    }

    @Test fun hardlinkedSymlinkAndForeignApplicationRefused() {
        val build = source(acceptance)
        val jar = build.resolve("lib/$acceptance.jar")
        assertEquals(1, stageCli(platform, build, temp.resolve("wrong-app")).first)
        val other = build.resolve("lib/foreign.jar")
        Files.createLink(other, jar)
        assertEquals(1, stageCli(acceptance, build, temp.resolve("hardlink")).first)
        Files.delete(other)
        Files.createSymbolicLink(other, jar)
        assertEquals(1, stageCli(acceptance, build, temp.resolve("symlink")).first)
        listOf("wrong-app", "hardlink", "symlink").forEach { assertFalse(Files.exists(temp.resolve(it))) }
    }

    @Test fun existingTreeAndUnexpectedEnvelopeRefused() {
        val build = source(acceptance)
        val occupied = Files.createDirectory(temp.resolve("occupied"))
        assertEquals(1, stageCli(acceptance, build, occupied).first)
        assertEquals(0L, Files.list(occupied).use { it.count() })
        Files.writeString(build.resolve(QualificationControllerStage.ENVELOPE), "unsigned")
        assertEquals(1, stageCli(acceptance, build, temp.resolve("unsigned")).first)
        assertFalse(Files.exists(temp.resolve("unsigned")))
    }

    @Test fun actualSignedStageDispatchRefusesUnsignedBodyAndDoesNotWrite() {
        val build = source(platform)
        val target = temp.resolve("fresh-stage")
        val reviewed = QualificationControllerStage.stage(build, target, platform, build.resolve("lib/$platform.jar"))
        val raw = """{"schemaVersion":2,"qualificationClient":{},"publicRoots":{}}""".encodeToByteArray()
        val body = temp.resolve("unsigned-body.json")
        ReleasePrivateFiles.save(body, raw)
        val req = temp.resolve("stage.request.json")
        val request = QualificationStageInputsRequest(envelope = ActivationInput(body.toString(), ReleaseLocks.sha256(raw)),
            controllerStage = target.toString())
        ReleasePrivateFiles.save(req, Json.encodeToString(request).encodeToByteArray())
        var error = ""
        assertEquals(1, runCommand(arrayOf("qualification", "stage-inputs", req.toString()), {}, { error = it }))
        assertContains(error, "unsigned review body")
        assertFalse(Files.exists(target.resolve(QualificationControllerStage.ENVELOPE)))
        assertEquals(reviewed, QualificationControllerStage.inspect(target, platform, build.resolve("lib/$platform.jar")))
    }
}

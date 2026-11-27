package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Synthetic command transport only: no Podman, assets, mounts or image receipts. */
class QualificationClientBuildExecutionTest {
    private fun owned():Path=Files.createTempDirectory("qclient-owned-command-").also {
        Files.setPosixFilePermissions(it,PosixFilePermissions.fromString("rwx------"))
    }
    @Test fun `successful exit ACK survives later semantic refusal and cannot be replayed`() {
        val root=owned()
        var calls=0
        val runner=QualificationClientBuildExecution(RuntimeCommands { args ->
            assertTrue(Files.exists(root.resolve("base-build.intent.json")))
            assertEquals(listOf("build","--network=none","fixture"),args)
            calls++
            RuntimeCommandResult(0,"native completed")
        },{ })
        assertEquals(0,runner.command(root,"base-build",listOf("build","--network=none","fixture")).exitCode)
        assertEquals(1,calls)
        assertFails { error("semantic OCI mismatch after real successful build ACK") }
        val ack=Json.parseToJsonElement(ReleasePrivateFiles.read(root.resolve("base-build.ack.json")).decodeToString())
            .toString()
        assertTrue(ack.contains("\"exitCode\":0"))
        assertFails { runner.command(root,"base-build",listOf("build","--network=none","fixture")) }
        assertEquals(1,calls)
    }
    @Test fun `transport exception retains one original intent without forged exit ACK`() {
        val root=owned()
        var calls=0
        val runner=QualificationClientBuildExecution(RuntimeCommands { calls++; error("transport lost") },{ })
        assertFails { runner.command(root,"oci-save",listOf("save","fixture")) }
        assertTrue(Files.exists(root.resolve("oci-save.intent.json")))
        assertTrue(Files.exists(root.resolve("oci-save.transport-failure.json")))
        assertFalse(Files.exists(root.resolve("oci-save.ack.json")))
        assertFails { runner.command(root,"oci-save",listOf("save","fixture")) }
        assertEquals(1,calls)
    }
    @Test fun `selected retained BASE review and original predecessor bytes reverify without native transport`() {
        val baseId=System.getenv("P0_QCLIENT_OFFLINE_BASE") ?: return
        require(baseId=="qcb-base-c941a715df20")
        val op=GenerationRuntime.BASE.resolve("qualification-client-builds").resolve(baseId)
        val request=Json.decodeFromString<QualificationClientBuildRequest>(
            ReleasePrivateFiles.read(op.resolve("request.json"),65536).decodeToString())
        val inventory=ReleasePrivateFiles.read(Path.of(requireNotNull(request.inputInventory).path),65536)
        val inspect=ReleasePrivateFiles.read(Path.of(requireNotNull(request.inputInspect).path),65536).decodeToString()
        val execution=QualificationClientBuildExecution(RuntimeCommands { error("offline only") },
            { error("offline only") })
        val context=Path.of(request.assetContext)
        assertFails { execution.reviewed(request,context,inventory,inspect+" ") }
        val review=execution.reviewed(request,context,inventory,inspect)
        assertEquals(2,review.schemaVersion)
        assertEquals("BASE",review.phase)
        val original=QualificationPrerequisites.reviewedOriginalContext(context,review)
        val acquisition=original.parent.resolve("acquisition.result.json")
        val pin=ActivationInput(acquisition.toString(),review.acquisitionResultSha256)
        assertFails { QualificationPrerequisites.verifiedOfficialOriginals(pin.copy(sha256="0".repeat(64))) }
        val (acquired,selection)=QualificationPrerequisites.verifiedOfficialOriginals(pin)
        assertEquals(review.selectionSha256,acquired.selectedSha256)
        assertEquals(original.toString(),acquired.stagedContextPath)
        assertTrue(selection.assets.any { Files.isRegularFile(original.parent.resolve("${it.id}.copy-predecessor.json")) })
        assertTrue(Files.isRegularFile(original.parent.resolve("jdk-metadata-predecessor.json")))
    }
    @Test fun `capacity refuses before command intent or native transport`() {
        val root=owned()
        val runner=QualificationClientBuildExecution(RuntimeCommands { error("must not run") },
            { error("below resource floors") })
        assertFails { runner.command(root,"client-build",listOf("build","fixture")) }
        assertFalse(Files.exists(root.resolve("client-build.intent.json")))
    }
}

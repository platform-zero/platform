package net.datamancy.platform

import java.nio.file.Path
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.Test

/** Explicit read-only native test of preserved failed qca context; no staging,
 * mutation, replay, GET or inference of its missing acquisition result. */
class QualificationFullContextReadOnlyDiagnosticRealIntegrationTest {
    @Test fun retainedFailedBasePreBuildInputsPinpointExactReadOnlyBuilderReviewGate() {
        val base=Path.of("/mnt/media/p0-v3/release-generations")
        val context=base.resolve("qualification-client-acquisitions/qca-7348cf25a429/context")
        val parent=base.resolve("qualification-client-builds/qcb-jdk-2fc67f5218a7")
        val request=Json.decodeFromString<QualificationClientBuildRequest>(Files.readString(Path.of(
            "/mnt/media/p0-v3/image-acquisition-receipts/client-base-build-request-qcb-base-b00eb19d843c.json")))
        val runner=QualificationClientBuildExecution(RuntimeCommands {
            error("Preserved failed BASE diagnostic may not execute native commands") },{})
        runner.reviewed(request,context,Files.readAllBytes(parent.resolve("inventory.json")),
            Files.readString(parent.resolve("parent-inspect.stdout")))
    }
    @Test fun completedExactContextAndNativeParentPassOfflineBasePlanBeforeAnyBuild() {
        val base=Path.of("/mnt/media/p0-v3/release-generations")
        val context=base.resolve("qualification-client-acquisitions/qca-7348cf25a429/context")
        val result=Json.decodeFromString<QualificationOfficialAcquisitionResult>(Files.readString(
            context.parent.resolve("acquisition.result.json")))
        assertTrue(result.materializedContextReady && result.stagedContextPath==context.toString())
        val parent=base.resolve("qualification-client-builds/qcb-jdk-2fc67f5218a7")
        val inventory=Json.decodeFromString<AcquiredInventory>(Files.readString(parent.resolve("inventory.json")))
        val inspected=Files.readString(parent.resolve("parent-inspect.stdout"))
        val plan=QualificationClientBaseMaterialization.plan(context,inventory,inspected,
            "qcb-base-b00eb19d843c")
        QualificationClientBaseMaterialization.validate(plan)
        assertTrue(plan.argv.contains("--pull=never") && plan.argv.contains("--network=none") &&
            plan.argv.contains("--no-cache"))
    }
    @Test fun freshBoundedCopyPassesEntireProductionContextValidatorAfterOnlyTwoDescriptorModes() {
        val root=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/full-context-base-validator-diagnostic-qctx-486a6c7ceb41")
        val result=Files.readString(root.resolve("copy.result.json"))
        assertTrue(result.contains("\"selectedManifestRowsIndependentlyHashed\":3071"))
        val context=root.resolve("context")
        val old=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-1dc37dc60499/context")
        for(path in listOf("assets/source-manifest.json","qualified-client-base.Containerfile")) {
            val source=old.resolve(path);val copied=context.resolve(path)
            assertEquals(PosixFilePermissions.fromString("rw-------"),Files.getPosixFilePermissions(source,NOFOLLOW_LINKS))
            assertEquals(PosixFilePermissions.fromString("rw-r--r--"),Files.getPosixFilePermissions(copied,NOFOLLOW_LINKS))
            assertEquals(ReleaseLocks.sha256(Files.readAllBytes(source)),ReleaseLocks.sha256(Files.readAllBytes(copied)))
        }
        QualificationClientBaseMaterialization.validateStagedContext(context)
    }
    @Test fun preservedFailedFullContextPinpointsTheActualBaseValidatorRejection() {
        QualificationClientBaseMaterialization.validateStagedContext(Path.of(
            "/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-1dc37dc60499/context"))
    }
}

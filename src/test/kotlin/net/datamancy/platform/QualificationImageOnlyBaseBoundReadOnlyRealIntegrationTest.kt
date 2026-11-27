package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Explicit native, read-only execution of the existing builder's root review gate and
 * exact BASE plan on the approved derived candidate. It must never issue OCI commands. */
class QualificationImageOnlyBaseBoundReadOnlyRealIntegrationTest {
    @Test fun independentlyPublishedRootReviewAndPinnedV4PlannerPassBeforeAnyBaseEffect() {
        val base=Path.of("/mnt/media/p0-v3")
        val parent=base.resolve("release-generations/qualification-client-builds/qcb-jdk-2fc67f5218a7")
        val context=QualificationImageOnlyDerivedReview.derived
        val request=Json.decodeFromString<QualificationClientBuildRequest>(Files.readString(
            base.resolve("image-acquisition-receipts/client-base-build-request-qcb-base-42f1ad88a5c6.json")))
        val runner=QualificationClientBuildExecution(RuntimeCommands {
            error("Read-only BASE review and plan must never execute a native command") },{})
        val inventoryBytes=Files.readAllBytes(parent.resolve("inventory.json"))
        val inspect=Files.readString(parent.resolve("parent-inspect.stdout"))
        val review=runner.reviewed(request,context,inventoryBytes,inspect)
        assertEquals(2,review.schemaVersion)
        assertEquals(QualificationImageOnlyDerivedReview.MANIFEST,review.assetManifestSha256)
        assertEquals(QualificationImageOnlyDerivedReview.RECIPE,review.imageOnlyRecipeSha256)
        assertEquals(QualificationImageOnlyDerivedReview.original.toString(),review.originalContextPath)
        val inventory=Json.decodeFromString<AcquiredInventory>(inventoryBytes.decodeToString())
        val plan=QualificationClientBaseMaterialization.plan(context,inventory,inspect,request.buildId,
            review.imageOnlyRecipeSha256)
        QualificationClientBaseMaterialization.validate(plan)
        assertEquals(review.assetManifestSha256,plan.manifestSha256)
        assertEquals(review.imageOnlyRecipeSha256,plan.recipeSha256)
        assertTrue(plan.argv.contains(context.resolve("qualified-client-base-image-only-v4.Containerfile").toString()))
        assertTrue(plan.argv.containsAll(listOf("--pull=never","--network=none","--no-cache")))
    }
}

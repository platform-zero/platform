package net.datamancy.platform

import java.nio.file.Path
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** q74's successful disabled INSTALL and imported image are terminal history,
 * not transferable Worklane PREPARE or application success. */
class GenerationAfterQ74ProjectionTest {
    private val json=Json { encodeDefaults=true;ignoreUnknownKeys=false }
    @Test fun successorProjectsEveryOriginalPredecessorWithoutTransplantingItsNativeState() {
        val root=Path.of("/mnt/media/p0-v3/release-bootstrap-anchors/assembly/${GenerationAfterQ74Lineage.generation}")
        val request=GenerationAssembly.readRequest(root.resolve("assembly-request.r10-after-q74-imported-installed.budgeted.json"))
        assertEquals(GenerationAfterQ74Lineage.generation,request.id)
        assertEquals(request,json.decodeFromString<AssemblyRequest>(json.encodeToString(request)))
        GenerationAfterQ74Lineage.verify(assertNotNull(request.q74ImportedInstalledPredecessor),
            assertNotNull(request.q07PartialInstalledPredecessor),
            assertNotNull(request.q9bColdPreparedUninstalledPredecessor),
            assertNotNull(request.q583PreparedNoStartPredecessor),
            assertNotNull(request.isolatedFullWorklanePreparePredecessor),
            assertNotNull(request.q273UncertainImportPredecessor),
            assertNotNull(request.qc3PreparedNoStartPredecessor),
            assertNotNull(request.uncertainNativeImportPredecessor),
            assertNotNull(request.isolatedRootlessProbePredecessor))
        // This projects a fresh candidate from the historical request; leave the original receipt intact.
        val candidate = request.copy(abandonedPreparation = assertNotNull(request.abandonedPreparation).copy(
            correctedOwnershipSourceSha256 = AbandonedPreparationLineages.ownershipSourceSha256))
        val plan=GenerationAssembly().plan(candidate,GenerationAssembly.readInventory(root.resolve("inventory.json")))
        val projected=SiteOwnerships.project(plan.summary.request)
        assertEquals(plan.generation,projected)
        for((source,target) in listOf(request.q74ImportedInstalledPredecessor to projected.q74ImportedInstalledPredecessor,
            request.q07PartialInstalledPredecessor to projected.q07PartialInstalledPredecessor,
            request.q9bColdPreparedUninstalledPredecessor to projected.q9bColdPreparedUninstalledPredecessor,
            request.q583PreparedNoStartPredecessor to projected.q583PreparedNoStartPredecessor,
            request.isolatedFullWorklanePreparePredecessor to projected.isolatedFullWorklanePreparePredecessor,
            request.q273UncertainImportPredecessor to projected.q273UncertainImportPredecessor,
            request.qc3PreparedNoStartPredecessor to projected.qc3PreparedNoStartPredecessor,
            request.uncertainNativeImportPredecessor to projected.uncertainNativeImportPredecessor,
            request.isolatedRootlessProbePredecessor to projected.isolatedRootlessProbePredecessor,
            request.failedPreUnitStagePredecessor to projected.failedPreUnitStagePredecessor,
            request.preparedNoStartPredecessor to projected.preparedNoStartPredecessor)) assertEquals(source,target)
        assertEquals(projected,json.decodeFromString<GenerationRequest>(json.encodeToString(projected)))
        // The old budget envelope authenticates the original projection, not this new source digest.
        val original = projected.copy(abandonedPreparation = request.abandonedPreparation)
        GenerationWorkingEnvelopeIssuer.verify(original, listOf(plan.specs.single()))
        if (original != projected) kotlin.test.assertFailsWith<IllegalArgumentException> {
            GenerationWorkingEnvelopeIssuer.verify(projected, listOf(plan.specs.single()))
        }
        val envelope=json.decodeFromString<GenerationFirstStartEnvelope>(ReleasePrivateFiles.read(Path.of(
            "/mnt/media/p0-v3/release-bootstrap-anchors/workload/${request.id}/envelope.json"),4194304)
            .decodeToString(throwOnInvalidSequence=true))
        assertEquals(request.q74ImportedInstalledPredecessor,envelope.q74ImportedInstalledPredecessor)
        assertEquals(request.q07PartialInstalledPredecessor,envelope.q07PartialInstalledPredecessor)
        assertEquals(134,plan.specs.single().processes.size)
        assertTrue(projected.workingBudget!=null)
    }
}

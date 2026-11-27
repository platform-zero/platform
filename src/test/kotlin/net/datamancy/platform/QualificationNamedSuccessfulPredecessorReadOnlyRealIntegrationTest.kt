package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Read-only, all-asset proof before any new bounded copy effect. Neither the
 * preserved failed qca nor the named successful source acquisitions are edited. */
class QualificationNamedSuccessfulPredecessorReadOnlyRealIntegrationTest {
    @Test fun exactApproved179OriginalsHaveActualSuccessfulPredecessorAndNoNewHttpClaim() {
        val sha="01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4"
        val bytes=Files.readAllBytes(QualificationClientOfficialAssetAcquisition.selectionPath(sha))
        assertEquals(sha,ReleaseLocks.sha256(bytes))
        val selection=Json.decodeFromString<QualificationOfficialSelection>(bytes.decodeToString())
        val actor=QualificationClientOfficialAssetAcquisition.real({})
        val jdkMetadata=selection.assets.single { it.category=="JDK_UPSTREAM_METADATA" }
        val retainedFailed=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-1dc37dc60499")
        val jdkAck=Json.decodeFromString<QualificationOfficialTransferAck>(
            actor.originalAckEvidence(retainedFailed,jdkMetadata,jdkMetadata.expectedSha256).decodeToString())
        assertEquals(200,jdkAck.httpStatus)
        assertTrue(jdkAck.metadataObservationOnly)
        assertFalse(Files.exists(retainedFailed.resolve("temurin-jdk.ack.json")))
        val originals=selection.assets.filter { it.category!="JDK_UPSTREAM_METADATA" }
        assertEquals(179,originals.size)
        for(asset in originals) {
            System.err.println("READ_ONLY_NAMED_PREDECESSOR_ROW=${asset.id}")
            val (source,proof)=actor.reviewedSuccessfulPredecessor(asset,sha)
            assertTrue(Files.isRegularFile(source))
            assertEquals(asset.id,proof.assetId)
            assertEquals(asset.category,proof.category)
            assertEquals(asset.url,proof.url)
            assertEquals(source.fileName.toString(),"${asset.id}.original")
            assertEquals(source.parent.fileName.toString(),proof.sourceAcquisitionId)
            assertEquals(Files.size(source),proof.bytes)
            if(asset.id=="google-repository")
                assertEquals(proof.originalSha256,ReleaseLocks.sha256(Files.readAllBytes(source)))
            assertFalse(proof.newHttpAttempt)
            assertTrue(proof.copyComplete)
        }
        val emulator=selection.assets.single { it.id=="sdk-emulator" }
        assertFailsWith<Exception> { actor.reviewedSuccessfulPredecessor(
            emulator.copy(url="https://invalid.example/emulator.zip"),sha) }
        assertFailsWith<Exception> { actor.reviewedSuccessfulPredecessor(
            emulator.copy(category="CHROMIUM_ARCHIVE"),sha) }
        assertFailsWith<Exception> { actor.reviewedSuccessfulPredecessor(emulator,"0".repeat(64)) }
    }
}

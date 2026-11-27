package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Only one small, already reviewed source original; never performs a GET or
 * submits a full acquisition. Distinct from all failed qca operations. */
class QualificationNamedOriginalCopyRealIntegrationTest {
    @Test fun oneFreshActualCopyKeepsPredecessorHttpAckOnlyAtOldLocation() {
        val sha="01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4"
        val dest=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/named-original-copy-diagnostic-qcopy-baa35916b84a")
        assertFalse(Files.exists(dest))
        val originalSelection=Files.readAllBytes(QualificationClientOfficialAssetAcquisition.selectionPath(sha))
        assertEquals(sha,ReleaseLocks.sha256(originalSelection))
        val asset=Json.decodeFromString<QualificationOfficialSelection>(originalSelection.decodeToString())
            .assets.single { it.id=="google-repository" }
        val actor=QualificationClientOfficialAssetAcquisition.real({})
        actor.reviewedSuccessfulPredecessor(asset,sha)
        Files.createDirectory(dest,PosixFilePermissions.asFileAttribute(
            PosixFilePermissions.fromString("rwx------")))
        ReleasePrivateFiles.directory(dest)
        ReleasePrivateFiles.save(dest.resolve("selection.json"),originalSelection)
        val actual=actor.copySuccessfulOriginal(dest,asset,sha)
        assertEquals(asset.expectedSha256,actual)
        assertEquals(asset.expectedBytes,Files.size(dest.resolve("${asset.id}.original")))
        assertTrue(Files.isRegularFile(dest.resolve("${asset.id}.copy-intent.json")))
        assertTrue(Files.isRegularFile(dest.resolve("${asset.id}.copy-predecessor.json")))
        assertFalse(Files.exists(dest.resolve("${asset.id}.ack.json")))
        assertFalse(Files.exists(dest.resolve("${asset.id}.verified.json")))
        val sourceAck=actor.originalAckEvidence(dest,asset,actual)
        val proof=actor.reviewedSuccessfulPredecessor(asset,sha).second
        assertEquals(proof.sourceTransferAckSha256,ReleaseLocks.sha256(sourceAck))
    }
}

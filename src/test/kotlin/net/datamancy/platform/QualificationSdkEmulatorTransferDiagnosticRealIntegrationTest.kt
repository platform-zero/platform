package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** One-use bounded selected official SDK asset GET diagnostic, NOT a full qca or
 * context result. Separate from qca-8a partial unACKed stream; never replay it. */
class QualificationSdkEmulatorTransferDiagnosticRealIntegrationTest {
    @Test fun oneFreshReviewedEmulatorArchiveTransferHasActualCompleteAckOrPreservesFailure() {
        val dir=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/official-sdk-emulator-transfer-qnet-73488d288ffd")
        assertTrue(!Files.exists(dir))
        Files.createDirectory(dir,PosixFilePermissions.asFileAttribute(
            PosixFilePermissions.fromString("rwx------")))
        Files.setPosixFilePermissions(dir,PosixFilePermissions.fromString("rwx------"))
        val sha="01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4"
        val selectionBytes=Files.readAllBytes(QualificationClientOfficialAssetAcquisition.selectionPath(sha))
        assertEquals(sha,ReleaseLocks.sha256(selectionBytes))
        val selection=Json.decodeFromString<QualificationOfficialSelection>(selectionBytes.decodeToString())
        val asset=selection.assets.single { it.id=="sdk-emulator" && it.category=="ANDROID_SDK_ARCHIVE" }
        val index=selection.assets.single { it.category=="ANDROID_REPOSITORY_METADATA" }
        val previous=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-2bbf12196c95")
        val original=Files.readAllBytes(previous.resolve("${index.id}.original"))
        assertEquals(index.expectedSha256,ReleaseLocks.sha256(original))
        val actor=QualificationClientOfficialAssetAcquisition.real({
            val free=Files.getFileStore(dir).usableSpace/1048576L
            val mem=Files.readAllLines(Path.of("/proc/meminfo")).first {
                it.startsWith("MemAvailable:") }.trim().split(Regex("\\s+"))[1].toLong()/1024L
            require(free>=10240 && mem>=16384) { "Protected one-asset transfer floor" }
        })
        actor.androidArchiveBinding(original,index.url,asset)
        val ack=actor.transfer(dir,asset)
        assertEquals(200,ack.httpStatus)
        assertEquals(349658551L,ack.bytes)
        assertEquals("cbc7c3cfb83220b8a0f9c513fdab557712e74d339ec19ddffa43f23350ae9bdd",ack.actualSha256)
        assertEquals(asset.publishedSha1,ack.actualSha1)
        assertEquals(ack.bytes,Files.size(dir.resolve("sdk-emulator.original")))
        assertTrue(Files.exists(dir.resolve("sdk-emulator.verified.json")))
    }
}

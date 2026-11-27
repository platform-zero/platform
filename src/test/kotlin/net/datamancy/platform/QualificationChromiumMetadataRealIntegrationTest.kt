package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Explicit read-only candidate validation. This does not GET the browser index or archive. */
class QualificationChromiumMetadataRealIntegrationTest {
    @Test fun exactUnreviewedLocalMeasurementBrowserArchivePinBindsAcknowledgedOriginal() {
        val path=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/selection-review-"+
            "d516459078fe03dd224982517af9386000b9bd99d78381ffd29ba641c228a65b.json")
        val raw=Files.readAllBytes(path)
        assertEquals(18717,raw.size)
        assertEquals("d516459078fe03dd224982517af9386000b9bd99d78381ffd29ba641c228a65b",
            ReleaseLocks.sha256(raw))
        val candidate=Json.decodeFromString<QualificationOfficialSelection>(raw.decodeToString())
        val producer=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Proposed measured browser original requires independent selection review; no GET") },{})
        producer.validate(candidate)
        assertEquals(3,candidate.assets.size)
        val index=candidate.assets.single { it.category=="CHROMIUM_UPSTREAM_METADATA" }
        val archive=candidate.assets.single { it.category=="CHROMIUM_ARCHIVE" }
        val metadata=Files.readAllBytes(Path.of("/mnt/media/p0-v3/release-generations/"+
            "qualification-client-acquisitions/qca-634ad0e205c3/chromium-playwright-155-index.original"))
        assertEquals("6a346d802543e845c5e79715b99d58fc2bbf58f2a509dccc00f08b634dcb7894",
            ReleaseLocks.sha256(metadata))
        assertEquals(index.expectedSha256,archive.reviewedMetadataSha256)
        val browsers=Json.parseToJsonElement(metadata.decodeToString()).jsonObject.getValue("browsers").jsonArray
        val chromium=browsers.filter { it.jsonObject.getValue("name").jsonPrimitive.content=="chromium" }.single()
        assertEquals("1187",chromium.jsonObject.getValue("revision").jsonPrimitive.content)
        assertEquals("140.0.7339.16",chromium.jsonObject.getValue("browserVersion").jsonPrimitive.content)
        assertEquals("https://cdn.playwright.dev/dbazure/download/playwright/builds/chromium/1187/chromium-linux.zip",
            archive.url)
        assertEquals("395e829e88f9ff3fc108cc9a3db49907afd9f5860066e9678694b01a406ee979",
            archive.expectedSha256) // Locally MEASURED official HTTPS original, not publisher SHA.
        assertEquals(182166967L,archive.expectedBytes)
        assertTrue(candidate.contextFiles.isEmpty() && candidate.preliminaryDebMembers.isEmpty())
    }

    @Test fun exactPinnedPlaywright155CommitIndexObservationNeedsNoSdkLicence() {
        val path=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/selection-review-"+
            "cc1e140ea7fa8a23fec956f0c9f85a3adb31460476acdccca034593c1dcf143b.json")
        val raw=Files.readAllBytes(path)
        assertEquals(663,raw.size)
        assertEquals("cc1e140ea7fa8a23fec956f0c9f85a3adb31460476acdccca034593c1dcf143b",
            ReleaseLocks.sha256(raw))
        val candidate=Json.decodeFromString<QualificationOfficialSelection>(raw.decodeToString())
        QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Read-only metadata proposal must never GET") },{}).validate(candidate)
        assertEquals("METADATA_OBSERVATION",candidate.mode)
        assertTrue(!candidate.sdkLicenseReviewed && candidate.reviewedLicenseText.isEmpty())
        assertEquals("https://raw.githubusercontent.com/microsoft/playwright/"+
            "f992162f04ae0b0b5a0f4b6114b894215be98995/packages/playwright-core/browsers.json",
            candidate.assets.single().url)
        assertTrue(candidate.contextFiles.isEmpty() && candidate.preliminaryDebMembers.isEmpty())
    }
}

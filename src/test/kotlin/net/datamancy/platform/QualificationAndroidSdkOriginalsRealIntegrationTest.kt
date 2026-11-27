package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/** Selected read-only nativeIntegrationTest: reviewed-index bindings only, no SDK GET. */
class QualificationAndroidSdkOriginalsRealIntegrationTest {
    @Test fun exactStableEightSdkAndObservedJdk21SelectionIsNoContextAndNoGet() {
        val prior=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/selection-review-"+
            "44b95c1651918057253931b881398b5f75a8410a844c9b3228394706a15f1417.json")
        val path=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/selection-review-"+
            "6bfb8f0e2124de515513a87387cdc301d49b9fcd4be8772f0d0c74c00403c25f.json")
        val raw=Files.readAllBytes(path)
        assertEquals(22453,raw.size)
        assertEquals("6bfb8f0e2124de515513a87387cdc301d49b9fcd4be8772f0d0c74c00403c25f",
            ReleaseLocks.sha256(raw))
        val selection=Json.decodeFromString<QualificationOfficialSelection>(raw.decodeToString())
        val previous=Json.decodeFromString<QualificationOfficialSelection>(Files.readString(prior))
        assertEquals(previous.assets,selection.assets.take(10))
        assertEquals(previous.reviewedLicenseText,selection.reviewedLicenseText)
        assertEquals(12,selection.assets.size)
        QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Accepted original indexes bind proposed archives without any GET") },{}).validate(selection)
        val index=selection.assets.single { it.category=="JDK_UPSTREAM_METADATA" }
        val archive=selection.assets.single { it.category=="JDK21_ARCHIVE" }
        val metadata=Files.readAllBytes(Path.of("/mnt/media/p0-v3/release-generations/"+
            "qualification-client-acquisitions/qca-a1f38c9e06c5/temurin-jdk.original"))
        assertEquals(index.expectedSha256,ReleaseLocks.sha256(metadata))
        val retained=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Mutable Adoptium latest API must NOT be fetched again") },{})
            .retainedAdoptiumMetadata(Path.of("/mnt/media/p0-v3/release-generations/"+
                "qualification-client-acquisitions"),index)
        assertEquals(index.expectedSha256,ReleaseLocks.sha256(retained))
        assertEquals(1769,retained.size)
        assertEquals(index.expectedSha256,archive.reviewedMetadataSha256)
        assertEquals(207858352L,archive.expectedBytes)
        assertEquals("d7f5d5cf865a2902b70ff549b97586a7d3f234e016f041ab447ea740c7d66d1c",
            archive.expectedSha256)
        assertFalse(selection.contextFiles.isNotEmpty())
    }

    @Test fun exactEightStableApi34Api36ArchiveBindingsAndAcceptedLicence() {
        val path=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/selection-review-"+
            "44b95c1651918057253931b881398b5f75a8410a844c9b3228394706a15f1417.json")
        val raw=Files.readAllBytes(path)
        assertEquals(21585,raw.size)
        assertEquals("44b95c1651918057253931b881398b5f75a8410a844c9b3228394706a15f1417",
            ReleaseLocks.sha256(raw))
        val selection=Json.decodeFromString<QualificationOfficialSelection>(raw.decodeToString())
        val producer=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("Index-binding test must never GET an SDK archive") },{})
        producer.validate(selection)
        assertEquals("1f8729233617b193fd619213792ae16a41b95d2bbbf525dfe66998252ba68b16",
            ReleaseLocks.sha256(selection.reviewedLicenseText.encodeToByteArray()))
        val packages=selection.assets.filter { it.category=="ANDROID_SDK_ARCHIVE" }
        assertEquals(8,packages.size)
        val repo=Files.readAllBytes(Path.of("/mnt/media/p0-v3/release-generations/"+
            "qualification-client-acquisitions/qca-f74c4f2dd11c/google-repository.original"))
        val images=Files.readAllBytes(Path.of("/mnt/media/p0-v3/release-generations/"+
            "qualification-client-acquisitions/qca-918d6a7c1306/google-images.original"))
        for(asset in packages) {
            val index=selection.assets.single { it.expectedSha256==asset.reviewedMetadataSha256 }
            producer.androidArchiveBinding(if(asset.androidPackagePath.startsWith("system-images;")) images else repo,
                index.url,asset)
            assertEquals("",asset.expectedSha256) // SHA-256 awaits the actual original GET.
            assertEquals("",asset.androidArchiveRoot) // ZIP root not guessed pre-acquisition.
        }
        assertFalse(selection.contextFiles.isNotEmpty())
        assertEquals(4191729254L,packages.sumOf { it.expectedBytes })
    }
}

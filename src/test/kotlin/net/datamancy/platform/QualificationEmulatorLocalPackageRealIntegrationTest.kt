package net.datamancy.platform

import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Explicit nativeIntegrationTest only; reads failed qca originals and an UNREVIEWED
 * generated metadata proposal. Never runs avdmanager, sdkmanager or a GET. */
class QualificationEmulatorLocalPackageRealIntegrationTest {
    @Test fun fourAcknowledgedAvdOutputsRemainOnlyUnselectedTransientDiagnosticInputs() {
        val q=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-0a456d70c1c6")
        val names=listOf("p0v3-api34","p0v3-api34-reader","p0v3-api36","p0v3-api36-reader")
        for(name in names) {
            val ack=Files.readString(q.resolve("avd-generation/$name.ack.json"))
            assertTrue(ack.contains("\"exit\":\"0\""))
        }
        val actor=QualificationClientOfficialAssetAcquisition(
            QualificationOfficialTransport { error("Read-only selected AVD tree proof cannot GET") },{})
        val unselected=actor.measuredUnselectedAvdOutputs(q.resolve("avd-generation/avd"),names)
        assertEquals(2,unselected.size)
        assertTrue(unselected.all { it.toString().contains("AVDMANAGER_TRANSIENT_UNSELECTED_NOT_IMAGE_COPY") })
        assertTrue(!Files.exists(q.resolve("avd-generation/unselected-generated-userdata.json")))
        assertTrue(!Files.exists(q.resolve("acquisition.result.json")))
    }
    @Test fun exactLocalDiscoveryMetadataIsBoundToReviewedIndexAndArchiveProperties() {
        val q=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-3df14c9771fd")
        val selection=Json.decodeFromString<QualificationOfficialSelection>(
            Files.readString(q.resolve("selection.json")))
        val metadata=Files.readAllBytes(q.resolve("google-repository.original"))
        val props=Files.readAllBytes(q.resolve("context/assets/android-sdk/emulator/source.properties"))
        val actor=QualificationClientOfficialAssetAcquisition(
            object:QualificationOfficialTransport {
                override fun open(url:URI):Pair<Int,java.io.InputStream> =
                    error("Read-only metadata generator must never fetch")
            }, { error("No effects or capacity gate in read-only metadata test") })
        val generated=actor.reviewedLocalEmulatorPackageXml(selection,metadata,props)
        val sha="324318ab40f11a0a1dc294d613ed5f7b199f511d2fba431f16fd139e536f7f8d"
        assertEquals(sha,ReleaseLocks.sha256(generated))
        val proposal=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/emulator-local-package-UNREVIEWED-$sha.xml")
        assertTrue(generated.contentEquals(Files.readAllBytes(proposal)))
        assertTrue(generated.decodeToString().contains("FIRST_PARTY_LOCAL_GENERATED"))
        assertTrue(!Files.exists(q.resolve("context/assets/android-sdk/emulator/package.xml")))
        assertFailsWith<IllegalArgumentException> {
            actor.reviewedLocalEmulatorPackageXml(selection,metadata,props+"\nPkg.Revision=0.0.0\n".encodeToByteArray())
        }
        val changed=metadata.copyOf();changed[changed.lastIndex]=(changed.last().toInt() xor 1).toByte()
        assertFailsWith<IllegalArgumentException> {
            actor.reviewedLocalEmulatorPackageXml(selection,changed,props)
        }
    }
}

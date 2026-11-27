package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.assertFailsWith

/** Exact signed-index dependency-only review, never a .deb GET or installed package. */
class QualificationProposedSidX11OnlyRealIntegrationTest {
    @Test fun exactFiveSmallSignedX11DependencyPinsBeforeAnyNewOriginalTransfer() {
        val qca=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-7348cf25a429")
        val raw=Files.readAllBytes(qca.resolve("selection.json"))
        assertEquals("01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4",ReleaseLocks.sha256(raw))
        val selection=Json.decodeFromString<QualificationOfficialSelection>(raw.decodeToString())
        val already=selection.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }.map { it.packageName }.toSet()
        val five=setOf("libxtst6","libxkbfile1","x11-common","lsb-base","sysvinit-utils")
        assertEquals(162,already.size)
        assertTrue(already.intersect(five).isEmpty())
        val kind=selection.assets.associateBy { it.category }
        fun input(category:String):ActivationInput {
            val asset=requireNotNull(kind[category])
            val original=qca.resolve("${asset.id}.original")
            assertEquals(asset.expectedSha256,ReleaseLocks.sha256(Files.readAllBytes(original)))
            return ActivationInput(original.toString(),asset.expectedSha256)
        }
        val source=QualificationSeafileUpstreamSelection(input("SEAFILE_DEBIAN_INRELEASE"),
            input("SEAFILE_DEBIAN_SOURCES"),input("SEAFILE_ORIGINAL_TAR"))
        val packages=QualificationSeafileUpstreamSource.verifiedBinaryIndex(source,
            input("SEAFILE_DEBIAN_PACKAGES"),already+five)
        assertEquals(167,packages.size)
        val byName=packages.associateBy { it.packageName }
        assertEquals(five,byName.keys-already)
        val pins=mapOf(
            "libxtst6" to Triple("4f254f80b8984203474745d6428e8c2de2148f19b37aa01a601dbe9ac03196eb",25756L,"amd64"),
            "libxkbfile1" to Triple("989b61e0eb7f1f99d0e969a5957e9a857a95941d5c0e86d5e2b502008b4ac28e",76516L,"amd64"),
            "x11-common" to Triple("6705bb9e0b000a73be8262a8a0abfee9d3dbd1ccecd7ba77c35791739924db68",216756L,"all"),
            "lsb-base" to Triple("f8bedd167280e76636df3a1bc023cd2906d458916c1af4c1d7912c5b971fc642",4584L,"all"),
            "sysvinit-utils" to Triple("c7e957360dff89675b491e501b00047cf750695178cabab167c92fc260d358ec",34060L,"amd64"))
        for((name,pin) in pins) {
            val actual=byName.getValue(name)
            assertEquals(pin.first,actual.archiveSha256)
            assertEquals(pin.second,actual.archiveBytes)
            assertEquals(pin.third,actual.architecture)
            assertTrue(actual.filename.startsWith("pool/main/"))
            assertFalse(Files.exists(qca.resolve("deb-$name.original")))
        }
        assertTrue(byName.getValue("libxtst6").depends.contains("x11-common"))
        assertTrue(byName.getValue("x11-common").depends.contains("lsb-base"))
        assertTrue(byName.getValue("lsb-base").depends.any { it.startsWith("sysvinit-utils") })
        assertFailsWith<IllegalArgumentException> {
            QualificationSeafileUpstreamSource.dependencyClosure(packages.filterNot { it.packageName=="x11-common" })
        }
    }
}

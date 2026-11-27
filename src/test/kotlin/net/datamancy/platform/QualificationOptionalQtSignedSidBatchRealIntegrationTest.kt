package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Read-only follow-up to exhaustive actual image ELF graph; no new Debian GET or ABI claim. */
class QualificationOptionalQtSignedSidBatchRealIntegrationTest {
    @Test fun authenticatedSidHasExactlyTheTwoAdditionalGuiProviderCandidatesAndClosedExistingDependencies() {
        val old=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-7348cf25a429")
        val acquired=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-971aeb533cdc")
        val oldRaw=Files.readAllBytes(old.resolve("selection.json"))
        val newRaw=Files.readAllBytes(acquired.resolve("selection.json"))
        assertEquals("01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4",ReleaseLocks.sha256(oldRaw))
        assertEquals("162804c9f5fa4103a6d4e661b20d6c37f5c5cd176ea4adfe40fe83e5def7a5a3",ReleaseLocks.sha256(newRaw))
        val prior=Json.decodeFromString<QualificationOfficialSelection>(oldRaw.decodeToString())
        val newly=Json.decodeFromString<QualificationOfficialSelection>(newRaw.decodeToString())
        val priorNames=prior.assets.filter { it.category=="SEAFILE_DEBIAN_BINARY_PACKAGE" }
            .map { it.packageName }.toSet()
        val reviewedFive=newly.assets.map { it.packageName }.toSet()
        assertEquals(162,priorNames.size)
        assertEquals(setOf("libxtst6","libxkbfile1","x11-common","lsb-base","sysvinit-utils"),reviewedFive)
        val metadata=prior.assets.associateBy { it.category }
        fun original(category:String):ActivationInput {
            val pin=requireNotNull(metadata[category])
            val bytes=Files.readAllBytes(old.resolve("${pin.id}.original"))
            assertEquals(pin.expectedSha256,ReleaseLocks.sha256(bytes))
            return ActivationInput(old.resolve("${pin.id}.original").toString(),pin.expectedSha256)
        }
        val source=QualificationSeafileUpstreamSelection(original("SEAFILE_DEBIAN_INRELEASE"),
            original("SEAFILE_DEBIAN_SOURCES"),original("SEAFILE_ORIGINAL_TAR"))
        val names=priorNames+reviewedFive+setOf("libice6","libsm6")
        val rows=QualificationSeafileUpstreamSource.verifiedBinaryIndex(source,
            original("SEAFILE_DEBIAN_PACKAGES"),names)
        assertEquals(169,rows.size)
        val byName=rows.associateBy { it.packageName }
        assertEquals(names,byName.keys)
        val ice=byName.getValue("libice6")
        assertEquals("2:1.1.1-1",ice.version)
        assertEquals("amd64",ice.architecture)
        assertEquals("pool/main/libi/libice/libice6_1.1.1-1_amd64.deb",ice.filename)
        assertEquals("38185997162793b5dfb768644badc57852879784a2f9d83c6c4e47efa5e36698",ice.archiveSha256)
        assertEquals(65376L,ice.archiveBytes)
        assertTrue(ice.depends.contains("x11-common"))
        val sm=byName.getValue("libsm6")
        assertEquals("2:1.2.6-1",sm.version)
        assertEquals("amd64",sm.architecture)
        assertEquals("pool/main/libs/libsm/libsm6_1.2.6-1_amd64.deb",sm.filename)
        assertEquals("03038b3002e6f44322554e335d60d8ff87acfcf2e21c904b6866610a9913ee00",sm.archiveSha256)
        assertEquals(37264L,sm.archiveBytes)
        assertTrue(sm.depends.any { it.startsWith("libice6") })
        assertTrue(sm.depends.any { it.startsWith("libuuid1") })
        assertTrue("libuuid1" in priorNames && "x11-common" in reviewedFive)
        assertFalse(Files.exists(acquired.resolve("deb-libice6.original")))
        assertFalse(Files.exists(acquired.resolve("deb-libsm6.original")))
    }
}

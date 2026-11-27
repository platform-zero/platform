package net.datamancy.platform

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Explicit one-use nativeIntegrationTest diagnostic. No HTTP, derived signer, image,
 * final AVD row credit or guest: production four-command producer on a NEW copied
 * selection-bound SDK/JDK context, with the SAME strict output-tree validator. */
class QualificationFourAvdProductionDiagnosticRealIntegrationTest {
    @Test fun fourRealAvdsAndExactOutputTreeOnFreshDetachedVerifiedInputs() {
        val root=Path.of("/mnt/media/p0-v3/image-acquisition-receipts/avd-four-production-diagnostic-qavd-c488a03b7499")
        val operation=root.resolve("operation")
        val context=operation.resolve("context")
        val selectionBytes=Files.readAllBytes(operation.resolve("selection.json"))
        assertEquals("01ce16aeeea94a01db314ffa45b413ff61a883b3db3bdcfc913d5dab9cbb4eb4",
            ReleaseLocks.sha256(selectionBytes))
        assertTrue(Files.exists(root.resolve("copy.result.json")))
        assertFalse(Files.exists(operation.resolve("avd-generation")))
        val selection=Json.decodeFromString<QualificationOfficialSelection>(selectionBytes.decodeToString())
        val original=Path.of("/mnt/media/p0-v3/release-generations/qualification-client-acquisitions/qca-2bbf12196c95")
        val emulator=Files.readAllBytes(original.resolve("sdk-emulator.verified.json")).decodeToString()
        assertTrue(emulator.contains("cbc7c3cfb83220b8a0f9c513fdab557712e74d339ec19ddffa43f23350ae9bdd"))
        val actor=QualificationClientOfficialAssetAcquisition(QualificationOfficialTransport {
            error("The four-AVD diagnostic is offline and cannot GET") },{
            val available=java.nio.file.Files.readAllLines(Path.of("/proc/meminfo")).first {
                it.startsWith("MemAvailable:") }.trim().split(Regex("\\s+"))[1].toLong()/1024L
            val store=Files.getFileStore(root).usableSpace/1048576L
            require(available>=16384 && store>=10240) { "Protected four-AVD diagnostic floor" }
        })
        val rows=actor.createAvds(operation,context,selection,mapOf("sdk-emulator" to
            "cbc7c3cfb83220b8a0f9c513fdab557712e74d339ec19ddffa43f23350ae9bdd"))
        assertEquals(8,rows.size)
        val avdHome=operation.resolve("avd-generation/avd")
        val names=listOf("p0v3-api34","p0v3-api34-reader","p0v3-api36","p0v3-api36-reader")
        assertEquals(2,actor.measuredUnselectedAvdOutputs(avdHome,names).size)
        for(name in names) {
            val ack=Json.parseToJsonElement(Files.readString(operation.resolve("avd-generation/$name.ack.json"))).jsonObject
            assertEquals("0",ack.getValue("exit").jsonPrimitive.content)
            assertTrue(Files.size(operation.resolve("avd-generation/$name.stdout")) in 1..65536)
        }
        val unselected=Json.parseToJsonElement(Files.readString(
            operation.resolve("avd-generation/unselected-generated-userdata.json"))).jsonObject
        assertEquals(2,unselected.getValue("files").jsonArray.size)
        assertTrue(!Files.exists(avdHome.resolve("p0v3-api36.avd/userdata.img")))
        assertTrue(!Files.exists(avdHome.resolve("p0v3-api36-reader.avd/userdata.img")))
        for(row in rows) {
            assertEquals("AVD_GENERATED",row.archiveFormat)
            val target=context.resolve("assets/android-avd/").resolve(row.imagePath.removePrefix("/opt/android-avd/"))
            assertTrue(Files.isRegularFile(target,NOFOLLOW_LINKS) && target.toRealPath()==target)
            assertEquals(row.installedBytes,Files.size(target))
            assertEquals(row.installedSha256,ReleaseLocks.sha256(Files.readAllBytes(target)))
            assertEquals(PosixFilePermissions.fromString("rw-r--r--"),Files.getPosixFilePermissions(target,NOFOLLOW_LINKS))
        }
        assertFalse(Files.exists(operation.resolve("acquisition.result.json")))
        assertFalse(Files.exists(context.resolve("assets/source-manifest.json")))
    }
}

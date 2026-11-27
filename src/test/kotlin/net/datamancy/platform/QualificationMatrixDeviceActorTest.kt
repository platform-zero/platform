package net.datamancy.platform

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import kotlinx.serialization.json.*

class QualificationMatrixDeviceActorTest {
    @Test fun `reader must match its own native MAS link and device not owner identity`() {
        val h = "a".repeat(64)
        val reader = MatrixOriginalSession(MatrixOriginalPrincipal.ORIGINAL_READER,
            "case-00000000-0000-0000-0000-000000000001", "q-000000000001", "q-000000000001",
            h,h,h,h,"!OriginalRoom01:matrix.datamancy.net","@reader:matrix.datamancy.net",
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            "READERDEV1",h,h,ActivationInput("/fixture/reader",h),ActivationInput("/fixture/refresh",h),
            MatrixAcknowledgedHead(MatrixOriginalPrincipal.ORIGINAL_READER,
                "case-00000000-0000-0000-0000-000000000001","q-000000000001","q-000000000001",
                h,h,h,h,MatrixHeadState.VERIFIED_NO_ROTATIONS,0,0,0,null,h,h,h,null))
        val links = buildJsonObject {
            putJsonObject("reader") {
                put("nativeSubject",reader.masSubject); put("upstreamSubject",reader.upstreamSubject)
            }
            putJsonObject("owner") {
                put("nativeSubject","dddddddd-dddd-4ddd-8ddd-dddddddddddd")
                put("upstreamSubject","eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
            }
        }
        val localOracle=buildJsonObject {
            put("matrixOwnerId","@owner:matrix.datamancy.net")
            put("matrixReaderId",reader.matrixUserId)
            put("masSubject","dddddddd-dddd-4ddd-8ddd-dddddddddddd")
            put("masReaderSubject",reader.masSubject)
            put("roomId",reader.roomId)
            put("matrixUserId","@owner:matrix.datamancy.net")
        }
        val selected=QualificationMatrixDeviceActor.roleOracle(localOracle,reader)
        assertEquals(JsonPrimitive(reader.matrixUserId),selected.getValue("matrixUserId"))
        assertEquals(JsonPrimitive("@owner:matrix.datamancy.net"),localOracle.getValue("matrixUserId"))
        assertThrows(IllegalArgumentException::class.java) {
            QualificationMatrixDeviceActor.roleOracle(localOracle,reader.copy(principal=MatrixOriginalPrincipal.ORIGINAL_OWNER))
        }
        assertThrows(IllegalArgumentException::class.java) {
            QualificationMatrixDeviceActor.roleOracle(JsonObject(localOracle +
                ("masReaderSubject" to JsonPrimitive("other"))),reader)
        }
        assertEquals(1,QualificationMatrixDeviceActor.assertOriginalPrincipal(reader,
            reader.matrixUserId,setOf(reader.deviceId),links,h))
        for (wrong in listOf("@owner:matrix.datamancy.net","@other:matrix.datamancy.net")) {
            assertThrows(IllegalArgumentException::class.java) {
                QualificationMatrixDeviceActor.assertOriginalPrincipal(reader,wrong,
                    setOf(reader.deviceId),links,h)
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            QualificationMatrixDeviceActor.assertOriginalPrincipal(reader,reader.matrixUserId,
                setOf("OWNERDEV1"),links,h)
        }
        assertThrows(IllegalArgumentException::class.java) {
            QualificationMatrixDeviceActor.assertOriginalPrincipal(reader,reader.matrixUserId,
                setOf(reader.deviceId),JsonObject(links + ("reader" to links.getValue("owner"))),h)
        }
    }
    @Test fun `only exactly one genuinely new issuer ID can be selected`() {
        val before = setOf("ORIGINAL01", "READER002")
        assertEquals("ANDROID03", QualificationMatrixDeviceActor.oneNew(before,
            before + "ANDROID03"))
        for (after in listOf(before, before + setOf("NEW00001", "NEW00002"),
            setOf("READER002", "ANDROID03"), before + "lowercase", emptySet())) {
            assertThrows(IllegalArgumentException::class.java) {
                QualificationMatrixDeviceActor.oneNew(before, after)
            }
        }
    }
}

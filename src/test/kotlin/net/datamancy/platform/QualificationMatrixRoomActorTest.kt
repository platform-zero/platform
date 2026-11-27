package net.datamancy.platform

import kotlinx.serialization.json.*
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class QualificationMatrixRoomActorTest {
    private val generation = "q-123456789abc"
    private val source = "q-abcdef123456"
    private val room = "!OriginalRoom1234:matrix.datamancy.net"
    private val device = "DEVICE0001"
    private val original = buildJsonObject {
        put("generation", generation); put("room", room)
        put("sourceGeneration", source); put("ownerDeviceId", device)
    }
    @Test fun `capture rejects incomplete or false room result even when native intent SHA matches`() {
        val invocation="case-11111111-1111-1111-1111-111111111111"
        val bundle="a".repeat(64)
        val candidate="b".repeat(64)
        val manifest="c".repeat(64)
        val local=buildJsonObject {
            put("schemaVersion",1);put("action","PREPARE_ORIGINAL_ROOM")
            put("invocationId",invocation);put("phase","RESTORE")
            put("sourceGenerationId",source);put("targetGenerationId",generation)
            put("roomId",room);put("selectedManifestSha256",manifest)
        }.toString().encodeToByteArray()
        val native=buildJsonObject {
            put("schemaVersion",1);put("invocationId",invocation);put("phase","RESTORE")
            put("sourceGenerationId",source);put("targetGenerationId",generation)
            put("sourceBundleSha256",bundle);put("releaseCandidateSha256",candidate)
            put("selectedManifestSha256",manifest);put("roomId",room)
            put("selectedLivekitContainerId","d".repeat(64))
            put("localPrepareIntentSha256",ReleaseLocks.sha256(local))
            put("ownerOriginalReceiptSha256","e".repeat(64))
            put("readerOriginalReceiptSha256","f".repeat(64))
        }.toString().encodeToByteArray()
        val original=Json.parseToJsonElement(native.decodeToString()).jsonObject
        val result=buildJsonObject {
            for((key,value) in original) if(key!="localPrepareIntentSha256") put(key,value)
            put("ownerIntentSha256",ReleaseLocks.sha256(native))
            put("invalidTokenDenied",true);put("nativeRoomReadback",true)
            put("ownerEffectFenced",true);put("roomCreated",false)
        }
        fun check(value:JsonObject,localBytes:ByteArray=local)=
            QualificationMatrixRoomActor.requireCompletedNativeWebRoom(localBytes,native,
                value.toString().encodeToByteArray(),generation,"RESTORE",bundle,candidate)
        check(result)
        for(field in listOf("invalidTokenDenied","nativeRoomReadback","ownerEffectFenced")) {
            assertThrows(IllegalArgumentException::class.java) {
                check(JsonObject(result+(field to JsonPrimitive(false))))
            }
            assertThrows(IllegalArgumentException::class.java) {
                check(JsonObject(result.filterKeys { it!=field }))
            }
        }
        assertThrows(IllegalArgumentException::class.java) { check(result,local+byteArrayOf(10)) }
        assertThrows(IllegalArgumentException::class.java) {
            check(JsonObject(result+("ownerIntentSha256" to JsonPrimitive("0".repeat(64)))))
        }
    }
    @Test fun `separate native web prepare intent cannot select foreign room target or Android action`() {
        val prepared=buildJsonObject {
            put("schemaVersion",1);put("action","PREPARE_ORIGINAL_ROOM")
            put("invocationId","case-11111111-1111-1111-1111-111111111111")
            put("phase","RESTORE");put("sourceGenerationId",source)
            put("targetGenerationId",generation);put("roomId",room)
            put("selectedManifestSha256","a".repeat(64))
        }
        fun check(value:JsonObject)=QualificationMatrixRoomActor.verifyPrepareIntent(value,
            "case-11111111-1111-1111-1111-111111111111","RESTORE",source,generation,
            room,"a".repeat(64))
        check(prepared)
        for((field,value) in mapOf("action" to "ENSURE_ROOM", "phase" to "INSTALL",
            "targetGenerationId" to source,"sourceGenerationId" to generation,
            "selectedManifestSha256" to "b".repeat(64),"roomId" to "!Foreign1234:matrix.datamancy.net"))
            assertThrows(IllegalArgumentException::class.java) {
                check(JsonObject(prepared+(field to JsonPrimitive(value))))
            }
        assertThrows(IllegalArgumentException::class.java) {
            check(JsonObject(prepared+("adminToken" to JsonPrimitive("forbidden"))))
        }
    }
    @Test fun `only matching original local Android pre-effect intent is admitted`() {
        QualificationMatrixRoomActor.verifyLocalIntent(original, generation, room, source, device)
        for ((key, foreign) in mapOf("generation" to "q-000000000000", "room" to "!Different:matrix.datamancy.net",
            "sourceGeneration" to generation, "ownerDeviceId" to "DIFFERENT")) {
            val changed = JsonObject(original + (key to JsonPrimitive(foreign)))
            assertThrows(IllegalArgumentException::class.java) {
                QualificationMatrixRoomActor.verifyLocalIntent(changed, generation, room, source, device)
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            QualificationMatrixRoomActor.verifyLocalIntent(JsonObject(original + ("command" to JsonPrimitive("sh"))),
                generation, room, source, device)
        }
    }
}

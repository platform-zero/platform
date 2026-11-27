package net.datamancy.platform

import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals

class QualificationReviewedDerivedTransportAckTest {
    @Test fun `actual successful and failed child exits serialize before semantic checks`() {
        for(code in listOf(0,1,127)) {
            val output=if(code==0) "{\"path\":\"measured\"}\n".encodeToByteArray() else byteArrayOf()
            val record=Json.decodeFromString<Map<String,String>>(
                GenerationRuntime.reviewedDerivedTransportAck(code,output).decodeToString())
            assertEquals(code.toString(),record.getValue("exitCode"))
            assertEquals(output.size.toString(),record.getValue("stdoutBytes"))
            assertEquals(ReleaseLocks.sha256(output),record.getValue("stdoutSha256"))
        }
    }
}

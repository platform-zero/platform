package net.datamancy.platform

import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertFailsWith

/** Source-only relations; a real receipt still requires completed Pi RESTORE and native ACKs. */
class QualificationRestoreStartupProducerTest {
    private val hashA = "a".repeat(64)
    private val hashB = "b".repeat(64)
    private fun receipt() = ManagedRestoreStartupReceipt("q-111111111111", "q-222222222222",
        "source-lane", "target-lane", hashA, hashA, hashA, hashA, hashA, hashA,
        hashA, hashB, "original-window", "new-window", listOf("uncertain-tool"),
        hashA, hashA, hashB)
    private fun original(window: String = "original-window") = buildJsonObject {
        put("laneId", "source-lane"); put("windowId", window)
    }
    private fun verify(service: String, receipt: ManagedRestoreStartupReceipt = receipt(),
        window: String = "original-window", source: String = "q-111111111111",
        sourceLane: String = "source-lane") = QualificationRestoreStartupProducer.verifyManagedProjection(
        receipt, service, original(window), source, "q-222222222222", sourceLane,
        "target-lane", hashA, hashB)

    @Test fun `saved Pi result is insufficient without exact native owner completion ACK`() {
        val claim = "claim".encodeToByteArray()
        val result = "result".encodeToByteArray()
        val observation = "observation".encodeToByteArray()
        val oracle = "oracle".encodeToByteArray()
        val completion = NativeCaseCompletionRecord("case-11111111-1111-1111-1111-111111111111",
            ReleaseLocks.sha256(claim), ReleaseLocks.sha256(result),
            ReleaseLocks.sha256(observation), ReleaseLocks.sha256(oracle), hashA)
        QualificationRestoreStartupProducer.verifyNativePiCompletion(completion, claim, result,
            observation, oracle, hashA)
        assertFailsWith<IllegalArgumentException> {
            QualificationRestoreStartupProducer.verifyNativePiCompletion(completion, claim,
                "premature-result".encodeToByteArray(), observation, oracle, hashA)
        }
        assertFailsWith<IllegalArgumentException> {
            QualificationRestoreStartupProducer.verifyNativePiCompletion(completion, claim, result,
                observation, oracle, hashB)
        }
    }

    @Test fun `completed Pi singleton can be projected only onto exact Worklane original lane`() {
        verify("worklane")
        assertFailsWith<IllegalArgumentException> { verify("worklane", sourceLane = "foreign-lane") }
        assertFailsWith<IllegalArgumentException> { verify("worklane", source = "q-333333333333") }
        assertFailsWith<IllegalArgumentException> { verify("pi") }
    }

    @Test fun `TUIOS original window must be same independently issued Pi source window`() {
        verify("tuios")
        assertFailsWith<IllegalArgumentException> { verify("tuios", window = "other-source-window") }
        assertFailsWith<IllegalArgumentException> {
            verify("tuios", receipt = receipt().copy(targetPiWindowId = "original-window"))
        }
    }

    @Test fun `no target manifest reuse or foreign managed target lane`() {
        assertFailsWith<IllegalArgumentException> {
            verify("worklane", receipt = receipt().copy(targetManifestSha256 = hashA))
        }
        assertFailsWith<IllegalArgumentException> {
            verify("worklane", receipt = receipt().copy(targetLaneId = "source-lane"))
        }
    }
}

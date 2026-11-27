package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlinx.serialization.json.JsonPrimitive

/** Pure source-bound principal/ordinal contract; never contacts an issuer or host. */
class QualificationMatrixSessionProducerTest {
    private val h = "a".repeat(64)
    private val invocation = "case-00000000-0000-0000-0000-000000000001"
    private fun original(principal: MatrixOriginalPrincipal) = MatrixAcknowledgedHead(
        principal, invocation, "q-000000000001", "q-000000000001", h, h, h, h,
        MatrixHeadState.VERIFIED_NO_ROTATIONS, 0, 0, 0, null, h, h, h, null)

    @Test fun `capture head is typed original zero and owner reader cannot share an android step`() {
        val owner = original(MatrixOriginalPrincipal.ORIGINAL_OWNER)
        val reader = original(MatrixOriginalPrincipal.ORIGINAL_READER)
        val first = QualificationMatrixSessionRefresh.nextHead(owner,
            MatrixSessionUse.AndroidStep(invocation, 1)).copy(lastResultSha256 = h)
        assertEquals(JsonPrimitive("ORIGINAL_OWNER"),
            QualificationMatrixSessionRefresh.snapshot(first)["principal"])
        assertEquals(JsonPrimitive(1), QualificationMatrixSessionRefresh.snapshot(first)["androidActiveStep"])
        assertEquals(JsonPrimitive("ORIGINAL_READER"),
            QualificationMatrixSessionRefresh.snapshot(reader)["principal"])
        assertFails { QualificationMatrixSessionRefresh.nextHead(reader,
            MatrixSessionUse.AndroidStep(invocation, 1)) }
        assertFails { QualificationMatrixSessionRefresh.nextHead(first,
            MatrixSessionUse.LiveKitCase(invocation)) }
    }

    @Test fun `bound refuses exhausted or partial acknowledgement before another mutation`() {
        val head = original(MatrixOriginalPrincipal.ORIGINAL_OWNER)
        val pending = QualificationMatrixSessionRefresh.nextHead(head,
            MatrixSessionUse.LiveKitCase(invocation))
        assertFails { QualificationMatrixSessionRefresh.nextHead(pending,
            MatrixSessionUse.AndroidStep(invocation, 1)) }
        assertFails { QualificationMatrixSessionRefresh.nextHead(
            pending.copy(lastResultSha256 = h, globalSequence = 128),
            MatrixSessionUse.LiveKitCase("case-00000000-0000-0000-0000-000000000002")) }
    }
}

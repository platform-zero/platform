package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails

/** Pure ordinal/owner-lineage faults. Core alone runs these and the real MAS/native tests. */
class QualificationMatrixSessionRefreshTest {
    private val original = "case-00000000-0000-0000-0000-000000000001"
    private val next = "case-00000000-0000-0000-0000-000000000002"
    private val third = "case-00000000-0000-0000-0000-000000000003"
    private val h = "a".repeat(64)
    private fun originalHead(principal: MatrixOriginalPrincipal = MatrixOriginalPrincipal.ORIGINAL_OWNER) =
        MatrixAcknowledgedHead(principal, original, "q-000000000001", "q-000000000001", h, h, h, h,
            MatrixHeadState.VERIFIED_NO_ROTATIONS, 0, 0, 0, null, h, h, h, null)

    @Test fun `owner LiveKit may extend only a complete Android group and next Android consumes shared head`() {
        val refresh = QualificationMatrixSessionRefresh
        var head = originalHead()
        fun acknowledged(actor: MatrixSessionUse) = refresh.nextHead(head, actor).copy(lastResultSha256 = h)
        head = acknowledged(MatrixSessionUse.LiveKitCase(next))
        assertEquals(1, head.globalSequence)
        assertEquals(0, head.androidCompletedGroups)
        for (step in 1..4) {
            head = acknowledged(MatrixSessionUse.AndroidStep(original, step))
            assertEquals(if (step == 4) 0 else step, head.androidActiveStep)
            if (step < 4) assertFails { refresh.nextHead(head, MatrixSessionUse.LiveKitCase(next)) }
        }
        assertEquals(1, head.androidCompletedGroups)
        head = acknowledged(MatrixSessionUse.LiveKitCase(third))
        assertEquals(6, head.globalSequence)
        assertEquals(1, head.androidCompletedGroups)
        head = acknowledged(MatrixSessionUse.AndroidStep(next, 1))
        assertEquals(7, head.globalSequence)
        assertEquals(1, head.androidCompletedGroups)
        assertFails { refresh.nextHead(head, MatrixSessionUse.AndroidStep(original, 2)) }
        assertFails { refresh.nextHead(originalHead(MatrixOriginalPrincipal.ORIGINAL_READER),
            MatrixSessionUse.AndroidStep(original, 1)) }
        assertFails { refresh.nextHead(head.copy(globalSequence = 128),
            MatrixSessionUse.AndroidStep(next, 2)) }
        assertFails { refresh.nextHead(originalHead().copy(globalSequence = 1),
            MatrixSessionUse.LiveKitCase(third)) }
    }

    @Test fun `imported target cannot infer an original zero head from a missing directory or snapshot`() {
        val source = MatrixOriginalSession(MatrixOriginalPrincipal.ORIGINAL_OWNER, original,
            "q-000000000001", "q-000000000001", h, h, h, h,
            "!OriginalRoom01:matrix.datamancy.net", "@owner:matrix.datamancy.net",
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            "OWNERDEV01", h, h, ActivationInput("/unused/source-access", h),
            ActivationInput("/unused/source-refresh", h), originalHead())
        val imported = source.copy(generationId = "q-000000000002",
            head = source.head.copy(generationId = "q-000000000002"))
        QualificationMatrixSessionRefresh.requireLedgerPresence(source, false, false)
        QualificationMatrixSessionRefresh.requireLedgerPresence(source, true, false)
        assertFails { QualificationMatrixSessionRefresh.requireLedgerPresence(imported, false, false) }
        assertFails { QualificationMatrixSessionRefresh.requireLedgerPresence(imported, true, false) }
        QualificationMatrixSessionRefresh.requireLedgerPresence(imported, true, true)
    }

    @Test fun `capture at N leaves immutable snapshot while live source appends N plus one`() {
        val issuer = QualificationMatrixSessionRefresh
        val before = issuer.nextHead(originalHead(),MatrixSessionUse.LiveKitCase(original))
            .copy(lastResultSha256 = "b".repeat(64),latestRefreshSha256 = "c".repeat(64),
                latestAccessSha256 = "d".repeat(64))
        val captured = issuer.snapshot(before).toString().encodeToByteArray().copyOf()
        val nextHead = issuer.nextHead(before,MatrixSessionUse.LiveKitCase(next))
            .copy(lastResultSha256 = "e".repeat(64),latestRefreshSha256 = "f".repeat(64))
        assertEquals(1,before.globalSequence)
        assertEquals(2,nextHead.globalSequence)
        assertEquals("b".repeat(64),before.lastResultSha256)
        assertEquals("e".repeat(64),nextHead.lastResultSha256)
        assertEquals(captured.toList(),issuer.snapshot(before).toString().encodeToByteArray().toList())
        assertFails { issuer.nextHead(before,MatrixSessionUse.LiveKitCase(original)) }
    }

    @Test fun `eight cases consume one continuous rotating credential without shared refresh reuse`() {
        val issued = QualificationMatrixSessionRefresh
        var prior: String? = null
        for (case in 1..8) {
            val actor = "case-00000000-0000-0000-0000-%012d".format(case)
            for (step in 1..4) {
                val ordinal = (case - 1) * 4 + step
                assertEquals(ordinal,issued.nextOrdinal(ordinal - 1,prior,actor,step))
                prior = actor
            }
        }
        assertFails { issued.nextOrdinal(32,prior,"case-00000000-0000-0000-0000-000000000009",1) }
    }

    @Test fun `partial previous case and foreign same-case actor cannot begin another group`() {
        val issued = QualificationMatrixSessionRefresh
        assertFails { issued.nextOrdinal(0,original,original,1) }
        assertFails { issued.nextOrdinal(0,null,original,2) }
        assertFails { issued.nextOrdinal(1,original,next,2) }
        assertFails { issued.nextOrdinal(3,original,next,1) }
        assertFails { issued.nextOrdinal(4,original,original,1) }
        assertFails { issued.nextOrdinal(4,original,next,2) }
        assertEquals(5,issued.nextOrdinal(4,original,next,1))
        assertFails { issued.nextOrdinal(5,next,original,2) }
    }
}

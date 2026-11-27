package net.datamancy.acceptance

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.assertFailsWith

class QualificationPolicyTest {
    private val h = "a".repeat(64)
    private val other = "b".repeat(64)
    private val candidate = CandidateIdentity(h, h, h, h, h)
    private val cases = setOf("mail-native", "sogo-browser")
    private fun trial(n: Int, identity: CandidateIdentity = candidate) = QualificationTrial(
        n, "trial-$n", identity, TrialOutcome.PASSED, "install-$n", "restore-$n", "snapshot-$n",
        true, true, cases.associateWith { CheckOutcome.PASSED }, cases.associateWith { CheckOutcome.PASSED },
        ReleaseGate.requiredRepositories.associateWith { UnitLines(90, 100, true) }, h)
    private fun assess(vararg trials: QualificationTrial) = QualificationPolicy.assess(candidate, cases, trials.toList())
    private fun correction() = CorrectionRecord("fix-one", "trial-1", 1, candidate,
        candidate.copy(implementationSha256 = other), h, h, false)

    @Test fun `two passes are candidate bound self qualification not independent execution attestation`() {
        val result = assess(trial(1), trial(2))
        assertEquals(2, result.consecutivePasses)
        assertTrue(result.eligibleForAiEvaluation)
        assertFalse(result.independentAcceptance)
        assertFalse(result.executionAttested)
        assertEquals("automated-self-qualification", result.reviewMode)
        assertTrue(result.problems.isEmpty())
        assertEquals(0, assess().consecutivePasses)
        assertEquals(1, assess(trial(1)).consecutivePasses)
        assertEquals(2, assess(trial(1), trial(2), trial(3)).consecutivePasses)
    }

    @Test fun `failure is retained but fixes and fresh consecutive passes are permitted`() {
        val bad = trial(1).copy(outcome = TrialOutcome.FAILED)
        val changed = correction().after
        val history = listOf(bad, trial(2, changed), trial(3, changed))
        val result = QualificationPolicy.assess(changed, cases, history, listOf(correction()))
        assertEquals(2, result.consecutivePasses)
        assertEquals(TrialOutcome.FAILED, history.first().outcome)
        assertEquals(listOf("trial-1"), result.retainedFailureIds)
        assertEquals(0, assess(trial(1), trial(2), trial(3).copy(outcome = TrialOutcome.FAILED)).consecutivePasses)
        assertEquals(1, assess(trial(1), trial(2).copy(outcome = TrialOutcome.FAILED), trial(3)).consecutivePasses)
    }

    @Test fun `every relevant candidate change resets consecutive qualification`() {
        val changed = listOf(candidate.copy(implementationSha256 = other), candidate.copy(artifactsSha256 = other),
            candidate.copy(configurationSha256 = other), candidate.copy(acceptanceSha256 = other), candidate.copy(sitePolicySha256 = other))
        for (identity in changed) {
            assertEquals(1, QualificationPolicy.assess(identity, cases, listOf(trial(1), trial(2, identity))).consecutivePasses)
            assertEquals(0, QualificationPolicy.assess(identity, cases, listOf(trial(1), trial(2))).consecutivePasses)
        }
    }

    @Test fun `declared pass cannot hide missing failed skipped or inconclusive evidence`() {
        val invalid = listOf(trial(2).copy(cleanScopeVerified = false), trial(2).copy(restoreIsolationVerified = false),
            trial(2).copy(snapshotId = null), trial(2).copy(evidenceManifestSha256 = null),
            trial(2).copy(installed = emptyMap()), trial(2).copy(restored = emptyMap()),
            trial(2).copy(installed = trial(2).installed + ("unknown" to CheckOutcome.PASSED)),
            trial(2).copy(outcome = TrialOutcome.INCONCLUSIVE),
            trial(2).copy(outcome = TrialOutcome.RUNNING)) +
            listOf(CheckOutcome.FAILED, CheckOutcome.SKIPPED, CheckOutcome.INCONCLUSIVE).flatMap { outcome ->
                listOf(trial(2).copy(installed = cases.associateWith { outcome }),
                    trial(2).copy(restored = cases.associateWith { outcome }))
            } + listOf(UnitLines(90, 100, false), UnitLines(0, 0, true),
                UnitLines(-1, 100, true), UnitLines(101, 100, true), UnitLines(Long.MAX_VALUE, Long.MAX_VALUE, true)).map { lines ->
                    trial(2).copy(unitLines = trial(2).unitLines + ("platform" to lines))
                }
        for (value in invalid) assertEquals(0, assess(trial(1), value).consecutivePasses, value.toString())
    }

    @Test fun `two complete passes need neither coverage reports nor a percentage quota`() {
        val first = trial(1).copy(unitLines = emptyMap())
        val second = trial(2).copy(unitLines = mapOf("platform" to UnitLines(1, 100, true)))
        assertEquals(1, assess(first).consecutivePasses)
        assertEquals(2, assess(first, second).consecutivePasses)
        assertEquals(listOf("trial-1", "trial-2"), assess(first, second).qualifyingTrialIds)
        assertFalse(assess(first, second.copy(unitLines = mapOf("foreign" to UnitLines(1, 100, true)))).eligibleForAiEvaluation)
    }

    @Test fun `malformed and incomplete histories cannot be cherry picked into success`() {
        val invalid = listOf(trial(2).copy(ordinal = 3), trial(2).copy(id = "trial-1"), trial(2).copy(id = "../bad"),
            trial(2).copy(candidate = candidate.copy(artifactsSha256 = "bad")),
            trial(2).copy(installId = "install-1"), trial(2).copy(restoreId = "install-2"),
            trial(2).copy(snapshotId = "snapshot-1"), trial(2).copy(snapshotId = "../bad"),
            trial(2).copy(evidenceManifestSha256 = "bad"))
        for (value in invalid) assertFalse(assess(trial(1), value).eligibleForAiEvaluation)
        assertEquals(0, assess(trial(1).copy(outcome = TrialOutcome.RUNNING), trial(2)).consecutivePasses)
        assertFalse(QualificationPolicy.assess(candidate.copy(implementationSha256 = "bad"), cases,
            listOf(trial(1), trial(2))).eligibleForAiEvaluation)
        for (required in listOf(emptySet(), setOf("../bad")))
            assertFalse(QualificationPolicy.assess(candidate, required, listOf(trial(1), trial(2))).eligibleForAiEvaluation)
        assertFalse(QualificationPolicy.assess(candidate, cases, List(10001) { trial(it + 1) }).eligibleForAiEvaluation)
    }

    @Test fun `correcting a faulty test invalidates old evidence and requires fresh cycles`() {
        val corrected = candidate.copy(acceptanceSha256 = other)
        val fix = correction().copy(after = corrected, testDefinitionChanged = true, invalidatesPriorPass = true,
            recordedAfterOrdinal = 2)
        val invalidated = QualificationPolicy.assess(corrected, cases, listOf(trial(1), trial(2)), listOf(fix))
        assertEquals(0, invalidated.consecutivePasses)
        assertEquals(listOf("trial-1"), invalidated.invalidatedPassIds)
        assertEquals(2, QualificationPolicy.assess(corrected, cases,
            listOf(trial(1), trial(2), trial(3, corrected), trial(4, corrected)), listOf(fix)).consecutivePasses)
        // Even an unchanged digest does not allow rewriting a disproven pass.
        assertEquals(0, QualificationPolicy.assess(candidate, cases, listOf(trial(1), trial(2)),
            listOf(fix.copy(after = candidate, testDefinitionChanged = false))).consecutivePasses)
    }

    @Test fun `corrections must bind real trials evidence and test changes without concealing success invalidations`() {
        val bad = trial(1).copy(outcome = TrialOutcome.FAILED)
        val invalid = listOf(correction().copy(id = "../bad"), correction().copy(trialId = "missing"),
            correction().copy(recordedAfterOrdinal = 0), correction().copy(recordedAfterOrdinal = 4),
            correction().copy(before = candidate.copy(artifactsSha256 = other)),
            correction().copy(after = candidate.copy(artifactsSha256 = "bad")),
            correction().copy(diagnosisEvidenceSha256 = "bad"), correction().copy(regressionEvidenceSha256 = "bad"),
            correction().copy(testDefinitionChanged = true))
        for (fix in invalid) assertFalse(QualificationPolicy.assess(candidate, cases,
            listOf(bad, trial(2), trial(3)), listOf(fix)).eligibleForAiEvaluation)
        assertFalse(QualificationPolicy.assess(candidate, cases, listOf(trial(1), trial(2)), listOf(correction())).eligibleForAiEvaluation)
        assertFalse(QualificationPolicy.assess(candidate, cases, listOf(bad, trial(2), trial(3)),
            listOf(correction(), correction())).eligibleForAiEvaluation)
        assertFalse(QualificationPolicy.assess(candidate, cases, listOf(bad.copy(outcome = TrialOutcome.RUNNING)),
            listOf(correction())).eligibleForAiEvaluation)
        assertFalse(QualificationPolicy.assess(candidate, cases, listOf(bad), List(10001) { correction() }).eligibleForAiEvaluation)
    }

    @Test fun `retry policy distinguishes repeatable reads from potentially accepted writes`() {
        for (outcome in ObservedOutcome.entries) assertEquals(RetryDecision.FRESH_READ_ALLOWED,
            RetryPolicy.decide(OperationKind.READ_ONLY, outcome))
        assertEquals(RetryDecision.DO_NOT_REPEAT, RetryPolicy.decide(OperationKind.MUTATION, ObservedOutcome.SUCCEEDED, h))
        assertEquals(RetryDecision.RECONCILE_FIRST, RetryPolicy.decide(OperationKind.MUTATION, ObservedOutcome.UNCERTAIN, h))
        assertEquals(RetryDecision.RECONCILE_FIRST, RetryPolicy.decide(OperationKind.MUTATION, ObservedOutcome.FAILED_WITHOUT_EFFECT))
        assertEquals(RetryDecision.FRESH_MUTATION_ALLOWED,
            RetryPolicy.decide(OperationKind.MUTATION, ObservedOutcome.FAILED_WITHOUT_EFFECT, h))
        assertFailsWith<IllegalArgumentException> {
            RetryPolicy.decide(OperationKind.READ_ONLY, ObservedOutcome.UNCERTAIN, "bad")
        }
    }
}

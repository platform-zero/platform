package net.datamancy.acceptance

import java.security.MessageDigest
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** These records describe evidence; validation alone does not attest that a runner executed. */
@Serializable enum class QualificationScope { LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE }
@Serializable enum class TemporaryCredentialPolicy { AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED }
@Serializable enum class OffsiteCustodyStatus { DEFERRED_UNVERIFIED }

@Serializable
data class CandidateIdentity(
    val implementationSha256: String,
    val artifactsSha256: String,
    val configurationSha256: String,
    val acceptanceSha256: String,
    val sitePolicySha256: String,
    /** Candidate-bound local-only qualification; offsite custody is a separate, deferred claim. */
    val qualificationScope: QualificationScope = QualificationScope.LOCAL_ENCRYPTED_BACKUP_ISOLATED_RESTORE,
    /** Reuse only the already-authorized host broker subscription; no project key or owner PKCE fiction. */
    val temporaryCredentialPolicy: TemporaryCredentialPolicy =
        TemporaryCredentialPolicy.AUTHORIZED_HOST_BROKER_SUBSCRIPTION_INHERITED,
    val independentOffsiteCustodyVerified: Boolean = false,
    val offsiteCustodyStatus: OffsiteCustodyStatus = OffsiteCustodyStatus.DEFERRED_UNVERIFIED,
) {
    /** Separate portable release identity: stable across fresh generation and principal IDs.
     * Do not add run-specific fields to the historical canonical candidate preimage. */
    internal fun portableReleaseCandidate(releaseManifestSha256: String): String {
        require(valid() && releaseManifestSha256.matches(Regex("[a-f0-9]{64}")))
        val canonical = buildJsonObject { // canonical key order from the shared site contract
            put("profile", "private-native-bao-principals-v2")
            put("releaseManifestSha256", releaseManifestSha256)
            put("schemaVersion", 1)
            put("sitePolicySha256", sitePolicySha256)
        }.toString().encodeToByteArray()
        return MessageDigest.getInstance("SHA-256").digest(canonical).joinToString("") { "%02x".format(it) }
    }

    fun valid(): Boolean = !independentOffsiteCustodyVerified &&
        listOf(implementationSha256, artifactsSha256, configurationSha256,
            acceptanceSha256, sitePolicySha256).all { it.matches(Regex("[a-f0-9]{64}")) }
}

@Serializable enum class TrialOutcome { RUNNING, PASSED, FAILED, INCONCLUSIVE }
@Serializable enum class CheckOutcome { PASSED, FAILED, SKIPPED, INCONCLUSIVE }
@Serializable data class UnitLines(val covered: Long, val total: Long, val unitOnly: Boolean) {
    fun valid(): Boolean = unitOnly && total in 1..1_000_000_000L && covered in 0..total
    /** Historical schema-1 validation only; new qualification has no coverage quota. */
    fun sufficient(): Boolean = valid() && covered * 100 >= total * 90
}

@Serializable
data class QualificationTrial(
    val ordinal: Int,
    val id: String,
    val candidate: CandidateIdentity,
    val outcome: TrialOutcome,
    val installId: String,
    val restoreId: String,
    val snapshotId: String? = null,
    val cleanScopeVerified: Boolean = false,
    val restoreIsolationVerified: Boolean = false,
    val installed: Map<String, CheckOutcome> = emptyMap(),
    val restored: Map<String, CheckOutcome> = emptyMap(),
    val unitLines: Map<String, UnitLines> = emptyMap(),
    val evidenceManifestSha256: String? = null,
)

@Serializable
data class CorrectionRecord(
    val id: String,
    val trialId: String,
    val recordedAfterOrdinal: Int,
    val before: CandidateIdentity,
    val after: CandidateIdentity,
    val diagnosisEvidenceSha256: String,
    val regressionEvidenceSha256: String,
    val testDefinitionChanged: Boolean,
    val invalidatesPriorPass: Boolean = false,
)

@Serializable
data class QualificationAssessment(
    val reviewMode: String = "automated-self-qualification",
    val consecutivePasses: Int,
    val eligibleForAiEvaluation: Boolean,
    val problems: List<String>,
    val independentAcceptance: Boolean = false,
    val executionAttested: Boolean = false,
    val retainedFailureIds: List<String> = emptyList(),
    val invalidatedPassIds: List<String> = emptyList(),
    val qualifyingTrialIds: List<String> = emptyList(),
)

/**
 * Evaluates the complete ordered history, not a caller-selected pair of successful attempts.
 * Failures remain in history. Repairs are allowed; relevant changes require two fresh passes.
 * Concrete evidence is independently revalidated by WholeTrialEvaluator before authorization.
 * Coverage is diagnostic; there is no separate human or AI approval gate.
 */
object QualificationPolicy {
    private val id = Regex("[a-z][a-z0-9-]{0,95}")
    private val hash = Regex("[a-f0-9]{64}")

    fun assess(current: CandidateIdentity, requiredCases: Set<String>, history: List<QualificationTrial>,
               corrections: List<CorrectionRecord> = emptyList()): QualificationAssessment {
        val problems = mutableListOf<String>()
        if (!current.valid()) problems += "invalid current candidate binding"
        if (requiredCases.isEmpty() || requiredCases.any { !id.matches(it) }) problems += "invalid required case set"
        if (history.isEmpty()) problems += "no qualification trials"
        if (history.size > 10000 || corrections.size > 10000) problems += "qualification history exceeds bound"
        val trials = history.associateBy { it.id }
        if (trials.size != history.size) problems += "duplicate trial identity"
        val resources = mutableSetOf<String>()
        val snapshots = mutableSetOf<String>()
        for ((index, trial) in history.withIndex()) {
            if (trial.ordinal != index + 1 || !id.matches(trial.id) || !trial.candidate.valid()) {
                problems += "invalid trial identity or ordering: ${index + 1}"
            }
            for (resource in listOf(trial.installId, trial.restoreId)) {
                if (!id.matches(resource) || !resources.add(resource)) problems += "reused or invalid generation: ${trial.id}"
            }
            if (trial.snapshotId != null && (!id.matches(trial.snapshotId) || !snapshots.add(trial.snapshotId))) {
                problems += "reused or invalid snapshot: ${trial.id}"
            }
            if (trial.evidenceManifestSha256 != null && !hash.matches(trial.evidenceManifestSha256)) {
                problems += "invalid evidence manifest digest: ${trial.id}"
            }
            if (trial.outcome == TrialOutcome.RUNNING && index != history.lastIndex) {
                problems += "unfinished trial before later attempt: ${trial.id}"
            }
        }
        val correctionIds = mutableSetOf<String>()
        val invalidated = mutableSetOf<String>()
        for (correction in corrections) {
            val trial = trials[correction.trialId]
            if (!id.matches(correction.id) || !correctionIds.add(correction.id) || trial == null ||
                correction.recordedAfterOrdinal !in 1..history.size ||
                (trial != null && correction.recordedAfterOrdinal < trial.ordinal) ||
                !correction.before.valid() || !correction.after.valid() || trial.candidate != correction.before ||
                !hash.matches(correction.diagnosisEvidenceSha256) || !hash.matches(correction.regressionEvidenceSha256) ||
                correction.testDefinitionChanged != (correction.before.acceptanceSha256 != correction.after.acceptanceSha256) ||
                trial.outcome == TrialOutcome.RUNNING ||
                (trial.outcome == TrialOutcome.PASSED && !correction.invalidatesPriorPass)) {
                problems += "invalid correction record: ${correction.id}"
            }
            if (correction.invalidatesPriorPass) invalidated += correction.trialId
        }
        // Malformed history must not be interpreted as a merely failed attempt that can be skipped.
        if (problems.isNotEmpty()) return QualificationAssessment(consecutivePasses = 0,
            eligibleForAiEvaluation = false, problems = problems)

        val correctedThrough = corrections.maxOfOrNull { it.recordedAfterOrdinal } ?: 0
        var previous: CandidateIdentity? = null
        var consecutive = 0
        val streak = mutableListOf<String>()
        val failedChecks = mutableListOf<String>()
        for (trial in history) {
            if (trial.candidate != previous) { consecutive = 0; streak.clear() }
            previous = trial.candidate
            val complete = trial.ordinal > correctedThrough && trial.outcome == TrialOutcome.PASSED && trial.id !in invalidated &&
                trial.cleanScopeVerified && trial.restoreIsolationVerified && trial.snapshotId != null &&
                trial.evidenceManifestSha256 != null && trial.installed.keys == requiredCases &&
                trial.restored.keys == requiredCases &&
                trial.installed.values.all { it == CheckOutcome.PASSED } &&
                trial.restored.values.all { it == CheckOutcome.PASSED } &&
                ReleaseGate.requiredRepositories.containsAll(trial.unitLines.keys) && trial.unitLines.values.all { it.valid() }
            if (complete) { consecutive++; streak += trial.id } else {
                consecutive = 0; streak.clear()
                failedChecks += "trial not qualified: ${trial.id}"
            }
        }
        if (previous != current) consecutive = 0
        val count = consecutive.coerceAtMost(2)
        return QualificationAssessment(consecutivePasses = count, eligibleForAiEvaluation = count == 2,
            problems = if (count == 2) emptyList() else failedChecks + "two fresh consecutive passes required for current candidate",
            retainedFailureIds = history.filter { it.outcome in setOf(TrialOutcome.FAILED, TrialOutcome.INCONCLUSIVE) }.map { it.id },
            invalidatedPassIds = history.filter { it.id in invalidated && it.outcome == TrialOutcome.PASSED }.map { it.id },
            qualifyingTrialIds = if (count == 2) streak.take(2) else emptyList())
    }
}

@Serializable enum class OperationKind { READ_ONLY, MUTATION }
@Serializable enum class ObservedOutcome { SUCCEEDED, FAILED_WITHOUT_EFFECT, UNCERTAIN }
@Serializable enum class RetryDecision { FRESH_READ_ALLOWED, FRESH_MUTATION_ALLOWED, RECONCILE_FIRST, DO_NOT_REPEAT }

/** Permission for a NEW attempt, never permission to overwrite or replay an existing intent. */
object RetryPolicy {
    fun decide(kind: OperationKind, outcome: ObservedOutcome, authoritativeNoEffectEvidenceSha256: String? = null): RetryDecision {
        if (authoritativeNoEffectEvidenceSha256 != null) require(authoritativeNoEffectEvidenceSha256.matches(Regex("[a-f0-9]{64}"))) {
            "Invalid reconciliation evidence digest"
        }
        if (kind == OperationKind.READ_ONLY) return RetryDecision.FRESH_READ_ALLOWED
        if (outcome == ObservedOutcome.SUCCEEDED) return RetryDecision.DO_NOT_REPEAT
        return if (outcome == ObservedOutcome.FAILED_WITHOUT_EFFECT && authoritativeNoEffectEvidenceSha256 != null)
            RetryDecision.FRESH_MUTATION_ALLOWED else RetryDecision.RECONCILE_FIRST
    }
}

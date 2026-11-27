package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/** Wire contract shared with Platform; contains identities, never credentials. */
@Serializable data class ActivationDeployment(val generationId: String, val bundleSha256: String,
    val sitePolicySha256: String, val restrictedConfigurationSha256: String)
@Serializable data class ActivationBinding(val transactionId: String, val lockDigest: String,
    val acceptedJournalHead: String, val deployment: ActivationDeployment)
@Serializable data class QualifiedActivationPermit(val schemaVersion: Int = 1, val binding: ActivationBinding,
    val candidate: CandidateIdentity, val qualificationHead: String, val secondTrialId: String, val snapshotId: String,
    val evaluationHashes: Map<String, String>)
@Serializable internal data class ActivationUpdate(val sourceGeneration: String, val sourceBundleSha256: String,
    val targetGeneration: String, val candidateSha256: String, val sitePolicySha256: String, val intentSha256: String)
@Serializable internal data class ActivationJournalEntry(val transactionId: String, val lockDigest: String, val phase: String,
    val lastGood: String?, val snapshotId: String?, val prevHash: String, val hash: String,
    val deployment: ActivationDeployment? = null, val activationPermitSha256: String? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val update: ActivationUpdate? = null,
    @OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val qualificationSnapshotId: String? = null)
@Serializable data class ActivationConsumption(val schemaVersion: Int = 1, val generation: String,
    val permitSha256: String, val activationJournalHead: String, val qualificationHead: String,
    val claimJournalSha256: String)
@Serializable internal data class RetainedActivationConsumption(val permit: QualifiedActivationPermit,
    val consumption: ActivationConsumption, val claimJournal: String)

/** Complete evidence revalidation and one durable consumption per installed generation.
 * Qualification lock is held through the CREATE_NEW/fsync. Lost acknowledgements cannot consume again.
 * This grants only the bound transaction authority; it executes no service, Caddy or publication effect.
 */
class QualifiedActivation internal constructor(private val evaluator: WholeTrialEvaluator, private val consumptionRoot: Path) {
    companion object {
        val CONSUMPTION_ROOT: Path = Path.of("/mnt/media/p0-v3/release-activation-consumptions")
        fun production() = QualifiedActivation(WholeTrialEvaluator.production(), CONSUMPTION_ROOT)
        private val json = QualificationEvidence.json
        private val wire = Json { encodeDefaults = false; ignoreUnknownKeys = false }
        private val hash = Regex("[a-f0-9]{64}")
        fun digest(permit: QualifiedActivationPermit) = QualificationEvidence.hash(json.encodeToString(permit).toByteArray())
        private fun validate(binding: ActivationBinding) {
            require(binding.transactionId.matches(Regex("[a-z][a-z0-9-]{0,63}")) &&
                binding.deployment.generationId.matches(Regex("q-[a-f0-9]{12}")) &&
                listOf(binding.lockDigest, binding.acceptedJournalHead, binding.deployment.bundleSha256,
                    binding.deployment.sitePolicySha256, binding.deployment.restrictedConfigurationSha256).all(hash::matches)) {
                "Exact transaction, candidate generation, site and restricted configuration required"
            }
        }
    }
    private fun <T> checked(inventory: Path, manifest: Path, journal: Path, expectedHead: String,
        candidate: CandidateIdentity, binding: ActivationBinding, action: (QualifiedActivationPermit) -> T): T {
        validate(binding)
        return evaluator.withAssessment(inventory, manifest, journal, expectedHead, candidate) { verified, history ->
            require(verified.assessment.eligibleForAiEvaluation && verified.assessment.consecutivePasses == 2 &&
                verified.assessment.problems.isEmpty() && verified.activationGeneration == binding.deployment.generationId &&
                candidate.sitePolicySha256 == binding.deployment.sitePolicySha256) { "Activation must select the second qualified installation of this site" }
            val second = verified.assessment.qualifyingTrialIds.last()
            val trial = history.trials.single { it.id == second }
            val evaluation = json.decodeFromString<TrialEvaluationRecord>(QualificationEvidence.read(EvidenceFile(
                journal.parent.resolve("trial-$second.evaluation.json").toString(), verified.evaluationHashes.getValue(second))).decodeToString())
            require(evaluation.evidence.installBundle.sha256 == binding.deployment.bundleSha256 &&
                trial.installId == binding.deployment.generationId) { "Activation bundle differs from qualified installation" }
            action(QualifiedActivationPermit(binding = binding, candidate = candidate, qualificationHead = verified.journalHead,
                secondTrialId = second, snapshotId = requireNotNull(trial.snapshotId), evaluationHashes = verified.evaluationHashes.toSortedMap()))
        }
    }
    fun verify(inventory: Path, manifest: Path, journal: Path, expectedHead: String, candidate: CandidateIdentity,
        binding: ActivationBinding): QualifiedActivationPermit = checked(inventory, manifest, journal, expectedHead, candidate, binding) { it }

    internal fun verifyClaim(pin: EvidenceFile, permit: QualifiedActivationPermit): Pair<String, String> {
        val bytes = QualificationEvidence.read(pin, 1048576)
        require(bytes.last() == '\n'.code.toByte()) { "Incomplete activation journal" }
        val lines = bytes.decodeToString(throwOnInvalidSequence = true).dropLast(1).split('\n')
        require(lines.size == 7) { "Exact restricted transaction and activation claim required" }
        val entries = lines.map { wire.decodeFromString<ActivationJournalEntry>(it) }
        require(entries.map { it.phase } == listOf("PREPARED", "FROZEN", "SNAPSHOT_VERIFIED", "STAGED", "CUTOVER_RESTRICTED", "ACCEPTED", "ACTIVATION_STARTED"))
        val slug = Regex("[a-z][a-z0-9-]{0,63}")
        val qualificationSnapshot = entries[5].qualificationSnapshotId
        val update = entries.first().update
        require((entries.first().lastGood == null || slug.matches(requireNotNull(entries.first().lastGood))) &&
            permit.snapshotId.matches(Regex("cap-[a-f0-9]{12}")) &&
            entries[2].snapshotId?.matches(Regex("cap-[a-f0-9]{12}")) == true &&
            (qualificationSnapshot ?: entries[2].snapshotId) == permit.snapshotId &&
            (update == null || qualificationSnapshot != null)) { "Activation must use the functionally restored qualification snapshot" }
        if (update != null) require(update.sourceGeneration.matches(Regex("q-[a-f0-9]{12}")) &&
            update.sourceGeneration != update.targetGeneration && entries.first().lastGood == update.sourceGeneration &&
            update.targetGeneration == permit.binding.deployment.generationId &&
            update.sitePolicySha256 == permit.binding.deployment.sitePolicySha256 &&
            update.candidateSha256 == WholeTrialEvaluator.candidateSha256(permit.candidate) &&
            listOf(update.sourceBundleSha256, update.candidateSha256, update.sitePolicySha256, update.intentSha256).all(hash::matches)) {
            "Foreign or invalid immutable update authority"
        }
        var previous = "0".repeat(64)
        for ((index, entry) in entries.withIndex()) {
            require(entry.transactionId == permit.binding.transactionId && entry.lockDigest == permit.binding.lockDigest &&
                entry.update == update && entry.qualificationSnapshotId == (if (index < 5) null else qualificationSnapshot) &&
                entry.deployment == (if (update != null && index < 3) null else permit.binding.deployment) &&
                entry.lastGood == entries.first().lastGood &&
                entry.prevHash == previous && entry.hash == QualificationEvidence.hash(wire.encodeToString(entry.copy(hash = "")).toByteArray()) &&
                entry.activationPermitSha256 == if (index == 6) digest(permit) else null) { "Foreign or altered activation journal" }
            require(if (index < 2) entry.snapshotId == null else entry.snapshotId != null && entry.snapshotId == entries[2].snapshotId)
            previous = entry.hash
        }
        require(entries[5].hash == permit.binding.acceptedJournalHead)
        return previous to bytes.decodeToString()
    }
    fun consume(inventory: Path, manifest: Path, journal: Path, expectedHead: String, candidate: CandidateIdentity,
        binding: ActivationBinding, expectedPermit: String, claimJournal: EvidenceFile, consumptionDirectory: Path): ActivationConsumption =
        checked(inventory, manifest, journal, expectedHead, candidate, binding) { permit ->
            require(hash.matches(expectedPermit) && digest(permit) == expectedPermit) { "Activation evidence changed since admission" }
            require(consumptionDirectory == consumptionRoot) { "Alternate activation consumption namespace refused" }
            QualificationEvidence.directory(consumptionDirectory)
            val destination = consumptionDirectory.resolve("${binding.deployment.generationId}.consumed.json")
            require(!Files.exists(destination, NOFOLLOW_LINKS)) { "Generation activation already consumed or uncertain; never replay" }
            val (head, retained) = verifyClaim(claimJournal, permit)
            val consumption = ActivationConsumption(generation = binding.deployment.generationId, permitSha256 = expectedPermit,
                activationJournalHead = head, qualificationHead = expectedHead, claimJournalSha256 = claimJournal.sha256)
            QualificationEvidence.save(destination, json.encodeToString(RetainedActivationConsumption(permit, consumption, retained)))
            consumption
        }
}

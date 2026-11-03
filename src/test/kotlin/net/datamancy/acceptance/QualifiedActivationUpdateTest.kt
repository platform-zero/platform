package net.datamancy.acceptance

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.*

/** Hash-chain parser tests only. No activation, controller, or native service is invoked. */
class QualifiedActivationUpdateTest {
    private val wire = Json { encodeDefaults = false }
    private val h = "a".repeat(64)
    private val candidate = CandidateIdentity(h, h, h, h, h)
    private val deployment = ActivationDeployment("q-000000000002", h, h, h)
    private val update = ActivationUpdate("q-000000000001", h, deployment.generationId,
        WholeTrialEvaluator.candidateSha256(candidate), h, h)
    private val snapshot = "cap-000000000002"

    private fun chain(root: Path, authority: ActivationUpdate? = update, qualification: String? = snapshot,
                      mutate: (Int, ActivationJournalEntry) -> ActivationJournalEntry = { _, entry -> entry }): Pair<EvidenceFile, QualifiedActivationPermit> {
        val entries = mutableListOf<ActivationJournalEntry>()
        var permit = QualifiedActivationPermit(binding = ActivationBinding("unit-update", h, h, deployment), candidate = candidate,
            qualificationHead = h, secondTrialId = "trial-two", snapshotId = snapshot, evaluationHashes = emptyMap())
        val phases = listOf("PREPARED", "FROZEN", "SNAPSHOT_VERIFIED", "STAGED", "CUTOVER_RESTRICTED", "ACCEPTED", "ACTIVATION_STARTED")
        for ((index, phase) in phases.withIndex()) {
            val entry = mutate(index, ActivationJournalEntry("unit-update", h, phase,
                authority?.sourceGeneration, if (index < 2) null else if (qualification == null) snapshot else "cap-000000000001",
                entries.lastOrNull()?.hash ?: "0".repeat(64), "",
                if (authority != null && index < 3) null else deployment,
                if (index == 6) QualifiedActivation.digest(permit) else null,
                authority, if (index < 5) null else qualification))
            val stamped = entry.copy(hash = QualificationEvidence.hash(wire.encodeToString(entry.copy(hash = "")).toByteArray()))
            entries += stamped
            if (index == 5) permit = permit.copy(binding = permit.binding.copy(acceptedJournalHead = stamped.hash))
        }
        val text = entries.joinToString("\n", postfix = "\n") { wire.encodeToString(it) }
        val path = root.resolve("claim.jsonl")
        Files.writeString(path, text)
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
        return EvidenceFile(path.toString(), QualificationEvidence.hash(text.toByteArray())) to permit
    }

    @Test fun `typed update binds deployment only at staged and separate qualified snapshot only at accepted`() {
        val root = Files.createTempDirectory("activation-update-unit-")
        try {
            val verifier = QualifiedActivation(WholeTrialEvaluator(true), root)
            fun verify(value: Pair<EvidenceFile, QualifiedActivationPermit>) = verifier.verifyClaim(value.first, value.second)
            assertTrue(verify(chain(root)).first.matches(Regex("[a-f0-9]{64}")))
            assertTrue(verify(chain(root, authority = null, qualification = null)).second.endsWith("\n"))
            assertTrue(verify(chain(root, authority = null)).second.contains("qualificationSnapshotId"))
            assertFails { verify(chain(root, qualification = null)) }
            for (bad in listOf(update.copy(sourceGeneration = deployment.generationId), update.copy(sourceGeneration = "foreign"),
                update.copy(sourceBundleSha256 = "bad"), update.copy(targetGeneration = "q-000000000003"),
                update.copy(candidateSha256 = "b".repeat(64)), update.copy(sitePolicySha256 = "b".repeat(64)),
                update.copy(intentSha256 = "bad"))) assertFails { verify(chain(root, authority = bad)) }
            for (index in 0..6) {
                assertFails { verify(chain(root) { i, entry -> if (i == index) entry.copy(update = null) else entry }) }
                assertFails { verify(chain(root) { i, entry -> if (i == index)
                    entry.copy(deployment = if (i < 3) deployment else null) else entry }) }
            }
            assertFails { verify(chain(root) { i, entry -> if (i == 0) entry.copy(lastGood = "q-000000000009") else entry }) }
            assertFails { verify(chain(root) { i, entry -> if (i == 4) entry.copy(qualificationSnapshotId = snapshot) else entry }) }
            assertFails { verify(chain(root) { i, entry -> if (i == 6) entry.copy(qualificationSnapshotId = null) else entry }) }
            assertFails { verify(chain(root, qualification = "cap-000000000009")) }
            // A legacy unbound chain cannot acquire a deployment at STAGED without typed update authority.
            assertFails { verify(chain(root, authority = null, qualification = null) { i, entry ->
                if (i < 3) entry.copy(deployment = null) else entry }) }
        } finally { Files.walk(root).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }
}

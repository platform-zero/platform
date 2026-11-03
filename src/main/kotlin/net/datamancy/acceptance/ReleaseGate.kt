package net.datamancy.acceptance

/** An invariant check for receipts emitted by future real test runners, NOT proof that those runners ran. */
data class InstallAttempt(
    val sequence: Int,
    val installId: String,
    val cleanV3ScopeVerified: Boolean,
    val functionalIds: Set<String>,
    val backupId: String,
    val restoreTargetId: String,
    val restoredFunctionalIds: Set<String>,
    val unitCoverageByRepo: Map<String, Double>,
)

object ReleaseGate {
    /** New v3 infrastructure is mandatory even though it is not part of the selected logical products. */
    val rssPacks = setOf("analysis", "aus", "aus-state", "china", "china-state", "tas", "us", "us-state", "world")
        .mapTo(mutableSetOf()) { "rss-pack-$it" }
    val requiredInfrastructure = setOf("openbao", "keykeeper", "worklane", "tuios", "pi", "human-agent-authorization", "identity-onboarding",
        "rss-jobs", "backup-restore") + rssPacks
    val requiredRepositories = setOf("platform", "keykeeper", "acceptance", "worklane")

    /** A pass requires fresh installs AND fresh, isolated restores with the complete inventory each time. */
    fun problems(attempts: List<InstallAttempt>, inventory: Set<String>, requiredRepos: Set<String>): List<String> {
        val problems = mutableListOf<String>()
        if (inventory.isEmpty()) problems += "empty service inventory"
        if (requiredRepos.isEmpty()) problems += "empty unit-coverage repository set"
        if (!requiredRepos.containsAll(requiredRepositories)) problems += "missing v3 unit-coverage repositories"
        if (attempts.size != 2) problems += "expected exactly two consecutive attempts; received ${attempts.size}"
        if (attempts.map { it.installId }.toSet().size != attempts.size ||
            attempts.any { it.installId.isBlank() }) problems += "install identifiers must be nonempty and distinct"
        if (attempts.map { it.backupId }.toSet().size != attempts.size ||
            attempts.any { it.backupId.isBlank() }) problems += "backup identifiers must be nonempty and distinct"
        if (attempts.map { it.restoreTargetId }.toSet().size != attempts.size ||
            attempts.any { it.restoreTargetId.isBlank() || it.restoreTargetId in attempts.map(InstallAttempt::installId) }) {
            problems += "restore targets must be nonempty, distinct and separate from installs"
        }
        for ((index, attempt) in attempts.withIndex()) {
            if (attempt.sequence != index + 1) problems += "attempt ${index + 1}: sequence mismatch"
            if (!attempt.cleanV3ScopeVerified) problems += "attempt ${index + 1}: clean v3-only scope unverified"
            val missingFunctional = (inventory + requiredInfrastructure) - attempt.functionalIds
            if (missingFunctional.isNotEmpty()) problems += "attempt ${index + 1}: ${missingFunctional.size} functional IDs missing"
            val missingRestored = (inventory + requiredInfrastructure) - attempt.restoredFunctionalIds
            if (missingRestored.isNotEmpty()) problems += "attempt ${index + 1}: ${missingRestored.size} restored IDs missing"
            val lowCoverage = requiredRepos.filter { (attempt.unitCoverageByRepo[it] ?: 0.0) !in 90.0..100.0 }
            if (lowCoverage.isNotEmpty()) problems += "attempt ${index + 1}: unit coverage below 90% or missing: ${lowCoverage.sorted().joinToString()}"
        }
        return problems
    }
}

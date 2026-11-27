package net.datamancy.acceptance

import kotlin.test.Test
import kotlin.test.assertTrue

class ReleaseGateTest {
    private val inventory = setOf("web", "job")
    private val repos = ReleaseGate.requiredRepositories
    private fun attempt(n: Int) = InstallAttempt(
        sequence = n,
        installId = "install-$n",
        cleanV3ScopeVerified = true,
        functionalIds = inventory + ReleaseGate.requiredInfrastructure,
        backupId = "backup-$n",
        restoreTargetId = "restore-$n",
        restoredFunctionalIds = inventory + ReleaseGate.requiredInfrastructure,
        unitCoverageByRepo = repos.associateWith { 90.0 },
    )

    @Test fun `vault infrastructure cannot disappear behind a successful keykeeper case`() {
        assertTrue("openbao" in ReleaseGate.requiredInfrastructure)
        val missing = attempt(1).copy(functionalIds = attempt(1).functionalIds - "openbao")
        assertTrue(ReleaseGate.problems(listOf(missing, attempt(2)), inventory, repos).any { it.contains("functional IDs missing") })
    }

    @Test fun `zero or one attempt is never two of two`() {
        assertTrue(ReleaseGate.problems(emptyList(), inventory, repos).isNotEmpty())
        assertTrue(ReleaseGate.problems(listOf(attempt(1), attempt(2)), inventory, emptySet()).isEmpty())
        assertTrue(ReleaseGate.problems(listOf(attempt(1)), inventory, repos).isNotEmpty())
    }

    @Test fun `distinct complete synthetic receipts satisfy the invariant only`() {
        assertTrue(ReleaseGate.problems(listOf(attempt(1), attempt(2)), inventory, repos).isEmpty())
    }

    @Test fun `v3 infrastructure is mandatory for both phases but coverage is diagnostic`() {
        val withoutInfrastructure = attempt(1).copy(functionalIds = inventory, restoredFunctionalIds = inventory)
        val withoutAcceptance = attempt(2).copy(unitCoverageByRepo = repos.minus("acceptance").associateWith { 90.0 })
        val problems = ReleaseGate.problems(listOf(withoutInfrastructure, withoutAcceptance), inventory,
            repos.minus("worklane"))
        assertTrue(problems.any { it.contains("functional IDs missing") })
        assertTrue(problems.any { it.contains("restored IDs missing") })
        assertTrue(problems.none { it.contains("coverage") })
        assertTrue(ReleaseGate.problems(listOf(attempt(1).copy(unitCoverageByRepo = emptyMap()),
            attempt(2).copy(unitCoverageByRepo = mapOf("platform" to 1.0))), inventory, repos).isEmpty())
    }

    @Test fun `reused install or backup and incomplete restore fail closed`() {
        val second = attempt(2).copy(
            installId = "install-1",
            backupId = "backup-1",
            restoreTargetId = "install-1",
            restoredFunctionalIds = setOf("web"),
            unitCoverageByRepo = mapOf("platform" to Double.NaN),
        )
        val problems = ReleaseGate.problems(listOf(attempt(1), second), inventory, repos)
        assertTrue(problems.any { it.contains("install identifiers") })
        assertTrue(problems.any { it.contains("backup identifiers") })
        assertTrue(problems.any { it.contains("restore targets") })
        assertTrue(problems.any { it.contains("restored IDs") })
        assertTrue(problems.any { it.contains("coverage") })
    }

    @Test fun `a dirty reinstall or missing functional case fails`() {
        val dirty = attempt(1).copy(cleanV3ScopeVerified = false, functionalIds = emptySet())
        val problems = ReleaseGate.problems(listOf(dirty, attempt(2)), inventory, repos)
        assertTrue(problems.any { it.contains("clean v3-only") })
        assertTrue(problems.any { it.contains("functional IDs missing") })
    }
}

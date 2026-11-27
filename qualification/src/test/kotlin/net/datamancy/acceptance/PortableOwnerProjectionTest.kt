package net.datamancy.acceptance

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails

class PortableOwnerProjectionTest {
    private val install = setOf("authorization-denial", "ordinary-boot-sealed", "recovery-unseal-binding",
        "root-retirement", "scoped-access", "threshold-unseal")
    private val definition = FunctionalCase(serviceId = "openbao", journey = "workflow", surface = Surface.HEADLESS,
        variant = CaseVariant.NATIVE, action = "read scoped original", runner = "scripts/qualified-runner.py",
        adapter = "runners/openbao-native.py", assertions = install,
        restoreAssertions = install + setOf("source-oracle-readback", "restore-isolation", "bootstrap-not-replayed"),
        runnerFiles = setOf("runners/openbao_infra.py", "runners/portable_site.py"),
        implementedPhases = setOf(ExecutionPhase.INSTALL, ExecutionPhase.RESTORE))

    @Test fun sameSelectedCaseAndInternalRouteAsOwner() {
        Coverage.requirePortableExecution(listOf(definition), ExecutionPhase.INSTALL)
        Coverage.requirePortableExecution(listOf(definition.copy(url = "https://bao:8200")), ExecutionPhase.RESTORE)
    }

    @Test fun engineeringSelectsSameExactAdapterFromCompleteManifestWithoutPhasePromotion() {
        val withdrawn = definition.copy(implementedPhases = emptySet())
        val neighbor = definition.copy(serviceId = "keykeeper")
        val full = listOf(withdrawn, neighbor)
        for (phase in ExecutionPhase.entries) {
            assertEquals(withdrawn, Coverage.selectPortableCase(full, phase, engineering = true))
            assertFails { Coverage.requirePortableExecution(full, phase) }
            assertFails { Coverage.requirePortableExecution(listOf(withdrawn), phase) }
            assertFails { Coverage.selectPortableCase(listOf(withdrawn, withdrawn), phase, engineering = true) }
            assertFails { Coverage.selectPortableCase(listOf(neighbor), phase, engineering = true) }
            assertFails { Coverage.selectPortableCase(listOf(withdrawn.copy(assertions = emptySet()), neighbor),
                phase, engineering = true) }
        }
    }

    @Test fun rejectsUnsupportedSuiteBeforeCasePreparation() {
        assertFails { Coverage.requirePortableExecution(listOf(definition, definition), ExecutionPhase.INSTALL) }
        for (foreign in listOf(definition.copy(url = "https://bao.cedar.example.test/"),
            definition.copy(adapter = "runners/keykeeper-native.py"),
            definition.copy(implementedPhases = setOf(ExecutionPhase.INSTALL)),
            definition.copy(runnerFiles = setOf("runners/openbao_infra.py")),
            definition.copy(restoreAssertions = install))) {
            assertFails { Coverage.requirePortableExecution(listOf(foreign), ExecutionPhase.RESTORE) }
        }
    }
}

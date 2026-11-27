package net.datamancy.platform

import java.util.concurrent.TimeUnit
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Actual retained q74 graph and 134 installed inactive units, not a PREPARE ACK. */
class Q74ImportedImageInstalledUnitTerminalTest {
    @Test fun retainedOriginalUnitsAndImportedImageRemainPhysicalAndUnacknowledged() {
        val root=GenerationRuntime.BASE.resolve(Q74ImportedImageInstalledUnitTerminal.generation)
        val pin=ActivationInput(root.resolve("imported-image-installed-disabled-units-uncertain-prepare-v1.disposition.json")
            .toString(),"ce55fff8f5ef80c2fe9122a57e5c0e375824093a3be9a0a6ab7fe3c9b0c9ca17")
        val bundle=Json.decodeFromString<GenerationBundle>(ReleasePrivateFiles.read(root.resolve("bundle.json"),4194304)
            .decodeToString(throwOnInvalidSequence=true))
        RecoveryDeadline.within(TimeUnit.MINUTES.toMillis(10)) {
          PrivateDeployment.withOrderedNativeLocks(listOf("q-74ba90c9136d-v2"),PrivateDeployment.BASE) {
            val original=Q74ImportedImageInstalledUnitTerminal.verifyLive(bundle,pin)
            assertEquals(134,original.installedUnitAudits.size)
            assertEquals(182993L,original.graphEntries)
            assertEquals(4338245632L,original.graphAllocatedBytes)
            assertTrue(original.originalStageResultAbsent && original.originalManagedResultAbsent &&
                original.originalWorklaneResultAbsent)
            assertFalse(original.applicationStarted)
            assertEquals(0,original.qualificationCycles)
          }
        }
    }
}

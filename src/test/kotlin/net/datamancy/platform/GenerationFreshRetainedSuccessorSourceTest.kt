package net.datamancy.platform

import kotlin.test.Test
import kotlin.test.assertFails

/** Source-only refusal fixtures. The real CURRENT pin is never minted by a fixture. */
class GenerationFreshRetainedSuccessorSourceTest {
    private val pin=GenerationFreshRetainedSuccessorSource.currentPin
    @Test fun `historical qcbad q07 and q74 IDs can never become the fresh successor`() {
        for (id in listOf(GenerationAfterQ74Lineage.generation,
            Q07PartialInstalledUnitTerminal.generation,Q74ImportedImageInstalledUnitTerminal.generation)) {
            assertFails { GenerationFreshRetainedSuccessorSource.retained(id,pin) }
        }
    }
    @Test fun `unknown pin and invalid fresh identifier refuse before any source issuance`() {
        assertFails { GenerationFreshRetainedSuccessorSource.retained("q-123456789abc",
            pin.copy(sha256="b".repeat(64))) }
        assertFails { GenerationFreshRetainedSuccessorSource.retained("q-invalid",pin) }
        assertFails { GenerationFreshRetainedSuccessorSource.retained("q-123456789abc",
            pin.copy(path="/tmp/untrusted-receipt.json")) }
    }
}

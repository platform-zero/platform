package net.datamancy.acceptance

import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertTrue

class CoverageTest {
    private val root = Path.of(".").toAbsolutePath().normalize()
    private val inventory = Inventory(1, listOf(ModuleInventory("service", List(89) { "service-$it" })))

    @Test fun `an empty manifest does not pass the inventory`() {
        val gaps = Coverage.gaps(inventory, CoverageManifest(1, emptyList(), emptyList()), root)
        assertTrue(gaps.any { it == "unclassified: service-0" })
        assertTrue(gaps.size >= 89)
    }

    @Test fun `declared tests without real runners and real routes do not pass`() {
        val targets = inventory.ids.map { Target(it, setOf(Surface.WEB)) }
        val cases = inventory.ids.map { FunctionalCase(it, Surface.WEB, "log in", "missing-test.kt", "http://localhost") }
        val gaps = Coverage.gaps(inventory, CoverageManifest(1, targets, cases), root)
        assertTrue(gaps.any { it.contains("missing or unsafe runner") })
        assertTrue(gaps.any { it.contains("not a real datamancy.net HTTPS route") })
    }

    @Test fun `Android and web require separate cases`() {
        val targets = inventory.ids.map { Target(it, setOf(Surface.WEB, Surface.ANDROID)) }
        val cases = inventory.ids.map { FunctionalCase(it, Surface.WEB, "log in", "missing-test.kt", "https://portal.datamancy.net") }
        val gaps = Coverage.gaps(inventory, CoverageManifest(1, targets, cases), root)
        assertTrue(gaps.any { it == "missing real ANDROID case: service-0" })
    }
}

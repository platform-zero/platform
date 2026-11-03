package net.datamancy.acceptance

import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertTrue

class CoverageTest {
    private val root = Path.of(".").toAbsolutePath().normalize()
    private val inventory = Inventory(1, "fixture", List(39) { "service-$it" })

    @Test fun `an empty manifest does not pass the inventory`() {
        val gaps = Coverage.gaps(inventory, CoverageManifest(1, emptyList(), emptyList()), root)
        assertTrue(gaps.any { it == "unclassified: service-0" })
        assertTrue(gaps.size >= 39 + ReleaseGate.requiredInfrastructure.size)
        assertTrue(gaps.any { it == "unclassified: keykeeper" })
        assertTrue(gaps.any { it == "unclassified: rss-jobs" })
        assertTrue(gaps.any { it == "unclassified: rss-pack-china-state" })
        assertTrue(gaps.any { it == "unclassified: rss-pack-analysis" })
    }

    @Test fun `declared tests without real runners and real routes do not pass`() {
        val targets = inventory.ids.map { Target(it, setOf(Surface.WEB)) }
        val cases = inventory.ids.map { FunctionalCase(it, Surface.WEB, "log in", "missing-test.kt", "http://localhost") }
        val gaps = Coverage.gaps(inventory, CoverageManifest(1, targets, cases), root)
        assertTrue(gaps.any { it.contains("missing or unsafe runner") })
        assertTrue(gaps.any { it.contains("not a real datamancy.net HTTPS route") })
    }

    @Test fun `real route declarations refuse embedded credentials query fragments and alternate ports`() {
        val targets = listOf(Target("service-0", setOf(Surface.WEB)))
        for (url in listOf("https://token@datamancy.net/", "https://datamancy.net/?token=private",
            "https://datamancy.net/#private", "https://datamancy.net:8443/", "https://notdatamancy.net/")) {
            val cases = listOf(FunctionalCase("service-0", Surface.WEB, "fixture", "missing-test.kt", url))
            assertTrue(Coverage.gaps(inventory, CoverageManifest(1, targets, cases), root)
                .any { it == "not a real datamancy.net HTTPS route: service-0" }, url)
        }
    }

    @Test fun `known official Android clients cannot be misclassified as headless`() {
        val selected = Coverage.inventory(Path.of("../platform/src/main/resources/products.json"))
        val targets = selected.ids.map { Target(it, setOf(Surface.HEADLESS)) }
        val problems = Coverage.gaps(selected, CoverageManifest(1, targets, emptyList()), root)
        for (id in setOf("ntfy", "mastodon", "jellyfin", "homeassistant", "seafile", "element", "synapse")) {
            assertTrue("Android app journey required: $id" in problems)
        }
    }

    @Test fun `Android and web require separate cases`() {
        val targets = inventory.ids.map { Target(it, setOf(Surface.WEB, Surface.ANDROID)) }
        val cases = inventory.ids.map { FunctionalCase(it, Surface.WEB, "log in", "missing-test.kt", "https://portal.datamancy.net") }
        val gaps = Coverage.gaps(inventory, CoverageManifest(1, targets, cases), root)
        assertTrue(gaps.any { it == "missing real ANDROID case: service-0" })
    }
}

package net.datamancy.acceptance

import java.nio.file.Path
import java.nio.file.Files
import java.util.Comparator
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

    @Test fun `only the v2 native Bao browser adapter can select the exact private Bao URL`() {
        val selected = Coverage.inventory(Path.of("../platform/src/main/resources/products.json"))
        val current = Coverage.manifest(root.resolve("cases/manifest.json"))
        val bao = current.cases.single { it.serviceId == "keykeeper" && it.surface == Surface.WEB }
        fun gaps(case: FunctionalCase) = Coverage.gaps(selected, current.copy(cases = listOf(case)), root)
        assertTrue(gaps(bao).none { "HTTPS route: keykeeper" in it || "private Bao UI route" in it })
        for (url in listOf("https://keykeeper.datamancy.net/", "https://bao:8200/", "https://bao:8200/ui/?x=1",
            "https://other:8200/ui/", "http://bao:8200/ui/")) {
            assertTrue("not the exact private Bao UI route: keykeeper" in gaps(bao.copy(url = url)), url)
        }
        assertTrue("not a real datamancy.net HTTPS route: keycloak" in gaps(bao.copy(serviceId = "keycloak")))
        assertTrue("not a real datamancy.net HTTPS route: keykeeper" in gaps(bao.copy(adapter = "runners/keykeeper-browser.py")))
    }

    @Test fun `known official Android clients cannot be misclassified as headless`() {
        val selected = Coverage.inventory(Path.of("../platform/src/main/resources/products.json"))
        val targets = selected.ids.map { Target(it, setOf(Surface.HEADLESS)) }
        val problems = Coverage.gaps(selected, CoverageManifest(1, targets, emptyList()), root)
        for (id in setOf("ntfy", "mastodon", "jellyfin", "homeassistant", "seafile", "element", "synapse")) {
            assertTrue("Android app journey required: $id" in problems)
        }
    }

    @Test fun `qualified adapter transitive local helpers must be pinned and cannot disappear`() {
        val suite = Files.createTempDirectory("closure-unit-")
        try {
            val scripts = Files.createDirectory(suite.resolve("scripts"))
            val runners = Files.createDirectory(suite.resolve("runners"))
            Files.writeString(scripts.resolve("qualified-runner.py"), "# synthetic unit runner, never executed")
            Files.writeString(runners.resolve("adapter.py"), """from helper import journey
helper = Path(__file__).with_name('extra.py')
shared = sibling('shared.py', 'shared_identity')
""")
            Files.writeString(runners.resolve("helper.py"), """from nested import check
""")
            Files.writeString(runners.resolve("extra.py"), "# synthetic extra helper")
            Files.writeString(runners.resolve("shared.py"), "# synthetic dynamic sibling dependency")
            Files.writeString(runners.resolve("nested.py"), "# synthetic nested helper")
            val case = FunctionalCase("ntfy", Surface.HEADLESS, "unit", "scripts/qualified-runner.py", adapter = "runners/adapter.py")
            val unpinned = Coverage.helperGaps(case, suite)
            assertTrue(unpinned.any { it.endsWith("runners/helper.py") })
            assertTrue(unpinned.any { it.endsWith("runners/extra.py") })
            assertTrue(unpinned.any { it.endsWith("runners/shared.py") })
            val complete = case.copy(runnerFiles = setOf("runners/helper.py", "runners/extra.py", "runners/shared.py", "runners/nested.py"))
            assertTrue(Coverage.helperGaps(complete, suite).isEmpty())
            Files.delete(runners.resolve("nested.py"))
            assertTrue(Coverage.helperGaps(complete, suite).any { it.contains("missing local helper") })
            val outside = Files.createTempFile("closure-outside-unit-", ".py")
            try {
                Files.createSymbolicLink(runners.resolve("nested.py"), outside)
                assertTrue(Coverage.helperGaps(complete, suite).any { it.contains("unsafe local helper") })
            } finally { Files.delete(outside) }
        } finally { Files.walk(suite).use { it.sorted(Comparator.reverseOrder()).forEach(Files::delete) } }
    }

    @Test fun `Android and web require separate cases`() {
        val targets = inventory.ids.map { Target(it, setOf(Surface.WEB, Surface.ANDROID)) }
        val cases = inventory.ids.map { FunctionalCase(it, Surface.WEB, "log in", "missing-test.kt", "https://portal.datamancy.net") }
        val gaps = Coverage.gaps(inventory, CoverageManifest(1, targets, cases), root)
        assertTrue(gaps.any { it == "missing real ANDROID case: service-0" })
    }
}

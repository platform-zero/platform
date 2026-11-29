package net.datamancy.acceptance

import java.nio.file.Path
import kotlin.test.*

class ApplianceBrowserTest {
    private val manifest = Path.of("cases/manifest.json").toRealPath()
    private val key = "keycloak--workflow--web--browser"

    @Test fun `select exactly one existing two-phase browser definition, not an alias or the basic witness`() {
        val full = Coverage.manifest(manifest)
        val case = Coverage.applianceBrowser(full, key)
        assertEquals("runners/keycloak-browser.py", case.adapter)
        for (wrong in listOf(case.copy(url = "https://auth.p0.home.arpa/"), case.copy(serviceId = "openbao"),
                case.copy(implementedPhases = setOf(ExecutionPhase.INSTALL)), case.copy(restoreAssertions = case.assertions),
                case.copy(adapter = "runners/guest_keycloak_browser.py"), case.copy(runnerFiles = emptySet()))) {
            assertFails { Coverage.applianceBrowser(full.copy(cases = listOf(wrong)), key) }
        }
        assertFails { Coverage.applianceBrowser(full.copy(cases = listOf(case, case)), key) }
        assertFails { Coverage.applianceBrowser(full, "bookstack--workflow--web--browser") }
    }

    @Test fun `private search selects the original search row and requires its own browser closure`() {
        val full = Coverage.manifest(manifest)
        val search = "searxng--workflow--web--browser"
        val row = Coverage.applianceBrowser(full, search)
        assertEquals("https://search.datamancy.net/", row.url)
        assertEquals("runners/searxng-browser.py", row.adapter)
        assertTrue(Coverage.helperGaps(row, manifest.parent.parent).isEmpty())
        for (bad in listOf(row.copy(url = "https://websearch.p0.home.arpa/"), row.copy(adapter = "runners/keycloak-browser.py"),
            row.copy(runnerFiles = row.runnerFiles - "runners/guest_searxng.cjs"), row.copy(restoreAssertions = row.assertions)))
            assertFails { Coverage.applianceBrowser(full.copy(cases = listOf(bad)), search) }
    }

    @Test fun `dry admission dispatches the shared runner with manifest and source pins, not a runner command`() {
        val args = listOf("/i", "0".repeat(64), "/new", "/elf", "1".repeat(64), "/pw", "/notice", "--no-effects")
        val cmd = QualifiedCaseExecutor.applianceBrowserCommand(manifest, key, true, args)
        assertEquals(manifest.parent.parent.resolve("scripts/qualified-runner.py").toString(), cmd[2])
        assertEquals(listOf("--check-appliance-browser", key), cmd.subList(3, 5))
        assertTrue(cmd.subList(5, 7).all { it.matches(Regex("[a-f0-9]{64}")) })
        assertEquals(args, cmd.drop(7))
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, key, false, args) }
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, key, true, args + "/runner") }
    }
}

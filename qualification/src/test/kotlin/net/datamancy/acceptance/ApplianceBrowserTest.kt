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

    @Test fun `Alertmanager cannot select the generic notice acceptance path`() {
        val id = "alertmanager--workflow--web--browser"
        val flag = "--use-original-alertmanager1-policy"
        val args = listOf("/i", "0".repeat(64), "/new", "/elf", "1".repeat(64), "/pw", "/policy")
        assertEquals(args + flag, QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + flag).takeLast(8))
        for (wrong in listOf("--accept-disposable-qbt-notice", "--no-effects", "--use-original-ntfy1-policy"))
            assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + wrong) }
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args.dropLast(1) + listOf("-", flag)) }
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, key, false, args + flag) }
    }

    @Test fun `Forgejo binds its native guest source closure and requires the original opt-in policy`() {
        val id = "forgejo--workflow--web--browser"
        val full = Coverage.manifest(manifest)
        val row = Coverage.applianceBrowser(full, id)
        assertEquals("runners/forgejo-browser.py", row.adapter)
        assertTrue(Coverage.helperGaps(row, manifest.parent.parent).isEmpty())
        assertFails { Coverage.applianceBrowser(full.copy(cases = listOf(row.copy(runnerFiles = row.runnerFiles - "runners/guest_forgejo_worker.py"))), id) }
        val args = listOf("/i", "0".repeat(64), "/new", "/elf", "1".repeat(64), "/pw", "/policy")
        val command = QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, true, args + "--no-effects")
        assertEquals(listOf("--check-appliance-browser", id), command.subList(3, 5))
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + "--accept-disposable-qbt-notice") }
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, true, args.dropLast(1) + listOf("-", "--no-effects")) }
        assertEquals(listOf("--execute-appliance-browser", id), QualifiedCaseExecutor.applianceBrowserCommand(manifest,
            id, false, args + "--use-original-forgejo1-policy").subList(3, 5))
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args.dropLast(1) + listOf("-", "--use-original-forgejo1-policy")) }
    }

    @Test fun `Prometheus review selects the distinct appliance row and cannot execute`() {
        val id = "prometheus--workflow--web--browser"
        val full = Coverage.manifest(manifest)
        val appliance = Coverage.applianceBrowser(full, id)
        val legacy = full.cases.single { it.evidenceKey() == id }
        assertEquals("runners/prometheus-browser.py", legacy.adapter)
        assertEquals("runners/guest_prometheus_case.py", appliance.adapter)
        assertTrue(Coverage.helperGaps(appliance, manifest.parent.parent).isEmpty())
        assertFails { Coverage.applianceBrowser(full.copy(applianceCases = listOf(legacy)), id) }
        assertFails { Coverage.applianceBrowser(full.copy(applianceCases = listOf(appliance, appliance)), id) }
        assertFails { Coverage.applianceBrowser(full.copy(applianceCases = listOf(appliance.copy(
            runnerFiles = appliance.runnerFiles - "runners/guest_prometheus_broker.py"))), id) }
        val args = listOf("/i", "0".repeat(64), "/new", "/elf", "1".repeat(64), "/pw", "/policy")
        assertEquals(listOf("--check-appliance-browser", id),
            QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, true, args + "--no-effects").subList(3, 5))
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + "--accept-disposable-qbt-notice") }
    }

    @Test fun `Grafana selects the appliance row without changing the legacy journey or admitting execution`() {
        val id = "grafana--workflow--web--browser"
        val full = Coverage.manifest(manifest)
        val row = Coverage.applianceBrowser(full, id)
        val legacy = full.cases.single { it.evidenceKey() == id }
        assertEquals("https://grafana.p0.home.arpa/", row.url)
        assertEquals("runners/guest_grafana_case.py", row.adapter)
        assertEquals("runners/grafana-browser.py", legacy.adapter)
        assertEquals("https://grafana.datamancy.net/", legacy.url)
        assertTrue(Coverage.helperGaps(row, manifest.parent.parent).isEmpty())
        assertFails { Coverage.applianceBrowser(full.copy(applianceCases = listOf(legacy)), id) }
        assertFails { Coverage.applianceBrowser(full.copy(applianceCases = listOf(row, row)), id) }
        assertFails { Coverage.applianceBrowser(full.copy(applianceCases = listOf(row.copy(
            runnerFiles = row.runnerFiles - "runners/guest_grafana_supervisor.py"))), id) }
        val args = listOf("/i", "0".repeat(64), "/new", "/elf", "1".repeat(64), "/pw", "/policy")
        assertEquals(listOf("--check-appliance-browser", id),
            QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, true, args + "--no-effects").subList(3, 5))
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + "--accept-disposable-qbt-notice") }
    }

    @Test fun `Element review selects distinct room workflow and cannot launch`() {
        val id = "element--workflow--web--browser"
        val full = Coverage.manifest(manifest)
        val row = Coverage.applianceBrowser(full, id)
        assertEquals("runners/guest_element_case.py", row.adapter)
        assertEquals("https://chat.p0.home.arpa/", row.url)
        assertEquals("https://chat.datamancy.net/", full.cases.single { it.evidenceKey() == id }.url)
        assertTrue(Coverage.helperGaps(row, manifest.parent.parent).isEmpty())
        assertFails { Coverage.applianceBrowser(full.copy(applianceCases = listOf(row.copy(
            runnerFiles = row.runnerFiles - "runners/guest_element_writes.cjs"))), id) }
        val args = listOf("/i", "0".repeat(64), "/new", "/elf", "1".repeat(64), "/pw", "/policy")
        assertEquals(listOf("--check-appliance-browser", id),
            QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, true, args + "--no-effects").subList(3, 5))
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + "--accept-disposable-qbt-notice") }
    }

    @Test fun `MAS review is private and cannot select legacy or Element`() {
        val id = "matrix-authentication-service--workflow--web--browser"
        val full = Coverage.manifest(manifest)
        val row = Coverage.applianceBrowser(full, id)
        val legacy = full.cases.single { it.evidenceKey() == id }
        assertEquals("runners/guest_mas_case.py", row.adapter)
        assertEquals("https://matrix-auth.p0.home.arpa/", row.url)
        assertEquals("https://login.datamancy.net/", legacy.url)
        assertTrue(Coverage.helperGaps(row, manifest.parent.parent).isEmpty())
        assertFails { Coverage.applianceBrowser(full.copy(applianceCases = listOf(legacy)), id) }
        assertFails { Coverage.applianceBrowser(full.copy(applianceCases = listOf(row.copy(
            runnerFiles = row.runnerFiles - "runners/guest_mas_links.sh"))), id) }
        val args = listOf("/i", "0".repeat(64), "/new", "/elf", "1".repeat(64), "/pw", "/policy")
        assertEquals(listOf("--check-appliance-browser", id),
            QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, true, args + "--no-effects").subList(3, 5))
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + "--accept-disposable-qbt-notice") }
    }

    @Test fun `ERPNext review selects only the private appliance row and cannot launch`() {
        val id = "erpnext--workflow--web--browser"
        val full = Coverage.manifest(manifest)
        val row = Coverage.applianceBrowser(full, id)
        val legacy = full.cases.single { it.evidenceKey() == id }
        assertEquals("runners/guest_erpnext_case.py", row.adapter)
        assertEquals("https://erp.p0.home.arpa/", row.url)
        assertEquals("https://erp.datamancy.net/", legacy.url)
        assertTrue(Coverage.helperGaps(row, manifest.parent.parent).isEmpty())
        assertFails { Coverage.applianceBrowser(full.copy(applianceCases = listOf(legacy)), id) }
        assertFails { Coverage.applianceBrowser(full.copy(applianceCases = listOf(row.copy(
            runnerFiles = row.runnerFiles - "runners/guest_erpnext_worker.py"))), id) }
        val args = listOf("/i", "0".repeat(64), "/new", "/elf", "1".repeat(64), "/pw", "/policy")
        assertEquals(listOf("--check-appliance-browser", id),
            QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, true, args + "--no-effects").subList(3, 5))
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + "--accept-disposable-qbt-notice") }
    }

    @Test fun `qBittorrent review pins only the appliance row and never launches`() {
        val id = "qbittorrent--workflow--web--browser"
        val full = Coverage.manifest(manifest)
        val row = Coverage.applianceBrowser(full, id)
        assertEquals("runners/guest_qbittorrent_case.py", row.adapter)
        assertEquals("https://qbittorrent.p0.home.arpa/", row.url)
        assertEquals("https://torrents.datamancy.net/", full.cases.single { it.evidenceKey() == id }.url)
        assertTrue(Coverage.helperGaps(row, manifest.parent.parent).isEmpty())
        assertFails { Coverage.applianceBrowser(full.copy(applianceCases = listOf(row.copy(
            runnerFiles = row.runnerFiles - "runners/qbittorrent_fixture.py"))), id) }
        val args = listOf("/i", "0".repeat(64), "/new", "/elf", "1".repeat(64), "/pw", "/policy")
        assertEquals(listOf("--check-appliance-browser", id),
            QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, true, args + "--no-effects").subList(3, 5))
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + "--accept-disposable-qbt-notice") }
    }

    @Test fun `SOGo keeps the original native browser closure check-only`() {
        val id = "sogo--workflow--web--browser"
        val full = Coverage.manifest(manifest)
        val row = Coverage.applianceBrowser(full, id)
        assertEquals("https://groupware.datamancy.net/", row.url)
        assertTrue(Coverage.helperGaps(row, manifest.parent.parent).isEmpty())
        assertFails { Coverage.applianceBrowser(full.copy(cases = listOf(row.copy(runnerFiles = row.runnerFiles - "runners/guest_sogo.py"))), id) }
        val args = listOf("/i", "0".repeat(64), "/new", "/elf", "1".repeat(64), "/pw", "/policy")
        assertEquals(listOf("--check-appliance-browser", id),
            QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, true, args + "--no-effects").subList(3, 5))
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + "--accept-disposable-qbt-notice") }
    }

    @Test fun `ntfy selects shipped reader and accepts only the original policy authority`() {
        val full = Coverage.manifest(manifest)
        val id = "ntfy--workflow--web--browser"
        val row = Coverage.applianceBrowser(full, id)
        assertEquals("runners/ntfy-browser.py", row.adapter)
        assertTrue(Coverage.helperGaps(row, manifest.parent.parent).isEmpty())
        assertFails { Coverage.applianceBrowser(full.copy(cases = listOf(row.copy(runnerFiles = row.runnerFiles - "runners/guest_ntfy_identity.cjs"))), id) }
        val args = listOf("/i", "0".repeat(64), "/new", "/elf", "1".repeat(64), "/pw", "/policy")
        val cmd = QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + "--use-original-ntfy1-policy")
        assertEquals(listOf("--execute-appliance-browser", id), cmd.subList(3, 5))
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + "--accept-disposable-qbt-notice") }
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, key, false, args + "--use-original-ntfy1-policy") }
    }

    @Test fun `only eligible cases can explicitly decline product notices for a scoped image`() {
        val args = listOf("/i", "0".repeat(64), "/new", "/elf", "1".repeat(64), "/pw", "-")
        for (id in listOf(key, "searxng--workflow--web--browser")) {
            assertEquals(args + "--no-product-notices", QualifiedCaseExecutor.applianceBrowserCommand(manifest, id,
                false, args + "--no-product-notices").drop(7))
            assertEquals(args + "--no-effects", QualifiedCaseExecutor.applianceBrowserCommand(manifest, id,
                true, args + "--no-effects").drop(7))
            assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, id, false, args + "--accept-disposable-qbt-notice") }
        }
        assertFails { QualifiedCaseExecutor.applianceBrowserCommand(manifest, "ntfy--workflow--web--browser", false,
            args + "--use-original-ntfy1-policy") }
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

package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import net.datamancy.appliance.contracts.ApplianceProcess
import net.datamancy.appliance.contracts.ApplianceSelection
import net.datamancy.appliance.contracts.ProbeKind
import net.datamancy.appliance.contracts.SelectedService
import net.datamancy.appliance.contracts.ServiceProbe
import net.datamancy.appliance.contracts.SiteInitializer
import net.datamancy.appliance.contracts.SliceBundle
import net.datamancy.appliance.contracts.SliceImage
import net.datamancy.appliance.contracts.sha256

class SelectionRuntimeTest {
    private fun process(name: String, state: Boolean = false, deps: List<String> = emptyList()) = SelectedService(
        "private-$name", 1, deps, ApplianceProcess("/bin/daemon", listOf("--serve"), 64,
            ServiceProbe(ProbeKind.HTTP_200, 8080, "/"), state = state, network = "closed"))
    private val parent = process("parent", state = true)
    private val child = process("child", deps = listOf("parent"))

    @Test fun dependencyOrderingRejectsMissingDependenciesAndCycles() {
        val selected = mapOf("child" to child, "parent" to parent)
        val bundle = release(1, selected)
        assertEquals(listOf("parent", "child"), bundle.order)
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(mapOf("child" to child)) }
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(selected + ("parent" to parent.copy(dependencies = listOf("child")))) }
    }

    @Test fun imageEnvironmentOptOutIsAClosedRendererEffect() {
        val process = requireNotNull(parent.process)
        val selected = mapOf("parent" to parent.copy(process = process.copy(inheritImageEnvironment = false)))
        val bundle = release(1, selected)
        val unit = ApplianceSelection.unit("parent")
        val text = bundle.files.getValue(unit)
        assertTrue(text.lineSequence().any { it.startsWith("PodmanArgs=") && it.endsWith(" --unsetenv-all") })
        assertFalse("--unsetenv-all" in release(1, mapOf("parent" to parent)).files.getValue(unit))
    }

    @Test fun mariadbRecipeRendersPrivateMounts() {
        val maria = SelectedService("shared-mariadb", 1, emptyList(), ApplianceProcess(
            "/usr/sbin/mariadbd", emptyList(), 384, ServiceProbe(ProbeKind.MARIADB_TLS, 3306),
            state = true, network = "db", inheritImageEnvironment = false, initializer = SiteInitializer.MARIADB_TLS_V1))
        val selected = mapOf("mariadb" to maria)
        assertEquals(listOf("mariadb"), ApplianceSelection.order(selected))
        val unit = ApplianceSelection.generated("mariadb", maria, "a".repeat(64))
        assertTrue("/state/mariadb/data:/p0/data:rw" in unit && "/state/mariadb/tls:/p0/tls:ro" in unit)
        assertFalse("clients" in unit || "PublishPort" in unit || "skip-grant-tables" in unit)
    }

    @Test fun openBaoRecipeKeepsAnIsolatedTlsListener() {
        val process = ApplianceProcess("/usr/bin/bao", emptyList(), 512,
            ServiceProbe(ProbeKind.OPENBAO_TLS, 8200), state = true, inheritImageEnvironment = false,
            initializer = SiteInitializer.OPENBAO_RAFT_V1)
        val spec = SelectedService("private-openbao", 1, emptyList(), process)
        val unit = ApplianceSelection.generated("openbao", spec, "a".repeat(64))
        assertTrue("Network=none\n" in unit && "Exec=server -config=/bao/server.hcl\n" in unit)
        assertTrue("PublishPort=" !in unit && "BAO_TOKEN" !in unit && "BAO_SKIP_VERIFY" !in unit)
    }

    @Test fun torrentRecipeRendersLocalNetworking() {
        val process = ApplianceProcess("/app/qbittorrent-nox", emptyList(), 320, ServiceProbe(ProbeKind.QBITTORRENT_AUTH, 8088, "/api/v2/app/preferences"),
            state = true, inheritImageEnvironment = false, initializer = SiteInitializer.QBITTORRENT_LOCAL_V1)
        val spec = SelectedService("private-qbittorrent", 1, emptyList(), process)
        val unit = ApplianceSelection.generated("qbittorrent", spec, "a".repeat(64))
        assertTrue("Network=none\n" in unit && "Entrypoint=/app/qbittorrent-nox\n" in unit && "User=10000:10000\n" in unit)
        assertFalse("PublishPort=" in unit || "operator-password" in unit)
    }

    @Test fun notebookRecipeKeepsTokenOutOfUnitAndHasNoNetworking() {
        val process = ApplianceProcess("/opt/conda/bin/jupyter-lab", emptyList(), 768, ServiceProbe(ProbeKind.HTTP_200, 8888, "/api"),
            state = true, inheritImageEnvironment = false, initializer = SiteInitializer.JUPYTER_NOTEBOOK_LOCAL_V1)
        val spec = SelectedService("private-jupyter-notebook", 1, emptyList(), process)
        val unit = ApplianceSelection.generated("jupyter-notebook", spec, "a".repeat(64))
        assertTrue("Network=none\n" in unit && "/p0/token:ro\n" in unit && "JUPYTER_TOKEN_FILE=/p0/token" in unit)
        assertFalse("PublishPort=" in unit || "JUPYTER_TOKEN=" in unit)
    }

    @Test fun bookStackRequiresItsMariaDbDependency() {
        val book = ApplianceProcess("/bin/sh", emptyList(), 512, ServiceProbe(ProbeKind.HTTP_200, 8088, "/login"),
            state = true, inheritImageEnvironment = false, network = "db", initializer = SiteInitializer.BOOKSTACK_LOCAL_V1)
        val maria = SelectedService("shared-mariadb", 1, emptyList(), ApplianceProcess("/usr/sbin/mariadbd", emptyList(), 384,
            ServiceProbe(ProbeKind.MARIADB_TLS, 3306), state = true, network = "db", inheritImageEnvironment = false,
            initializer = SiteInitializer.MARIADB_TLS_V1))
        val spec = SelectedService("private-bookstack", 1, listOf("mariadb"), book)
        val selected = mapOf("bookstack" to spec, "mariadb" to maria)
        assertEquals(listOf("mariadb", "bookstack"), ApplianceSelection.order(selected))
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(selected - "mariadb") }
        val unit = ApplianceSelection.generated("bookstack", spec, "a".repeat(64))
        assertTrue("Requires=p0-slice-mariadb.service\n" in unit && "runtime.env:/config/www/.env:ro\n" in unit)
        assertFalse("migration.env" in unit || "admin-password" in unit || "PublishPort=" in unit)
    }

    @Test fun kopiaIsAStatefulOperatorTaskAndNeverADaemon() = fixture {
        val p = ApplianceProcess("/bin/kopia", emptyList(), 384, ServiceProbe(ProbeKind.OPERATOR_TASK, 0),
            state = true, inheritImageEnvironment = false, initializer = SiteInitializer.KOPIA_REPOSITORY_V1)
        val spec = SelectedService("reference-kopia", 1, emptyList(), p)
        val selected = mapOf("kopia" to spec, "parent" to parent)
        val valid = release(1, selected)
        assertTrue("kopia.task" in valid.files)
        for ((action, result) in listOf("server" to null, "init" to "unexpected", "restore" to "../source", "restore" to null)) {
            assertFailsWith<IllegalArgumentException> { KopiaSite.checkOperation(action, result) }
        }
        KopiaSite.checkOperation("restore", "d".repeat(64))
        val runtime = runtime(build("kopia-seed", valid))
        runtime.boot()
        assertEquals(listOf("prepare:kopia", "start:parent"), events)
        assertFalse(Files.exists(units.resolve(ApplianceSelection.unit("kopia"))))
        runtime.update(build("drop-kopia", release(2, mapOf("parent" to parent))))
        assertEquals("Kopia is not in the active release",
            assertFailsWith<IllegalArgumentException> { runtime.kopia("init", null) }.message)
    }

    @Test fun failedProvisioningCleansUpWithoutFollowingLinks() = fixture {
        val state = dir.resolve("test")
        val orphan = Files.createDirectory(dir.resolve(".test-incomplete-held"))
        val outside = Files.writeString(dir.resolve("outside"), "retain")
        Files.createSymbolicLink(orphan.resolve("link"), outside)
        SiteCustody.deleteUnfollowed(orphan)
        assertEquals("retain", Files.readString(outside))
        assertFalse(Files.exists(orphan))
        assertFailsWith<IllegalArgumentException> { SiteCustody.prepare(state, "v1\n", { error("must not validate") }) {
            throw IllegalArgumentException("fixture provisioning failure")
        } }
        assertFalse(Files.exists(state))
        Files.list(dir).use { paths -> assertFalse(paths.anyMatch { it.fileName.toString().startsWith(".test-incomplete-") }) }
    }

    @Test fun orderedStartupAndRollbackOfSelectedArtifacts() = fixture {
        val seed = build("seed", release(1, mapOf("parent" to parent)))
        val runtime = runtime(seed)
        runtime.boot()
        val original = active()
        rejectStart = "child"
        val candidate = build("candidate", release(2, mapOf("parent" to parent, "child" to child)))
        assertFailsWith<IllegalStateException> { runtime.update(candidate) }
        assertEquals(original, active())
        assertEquals(setOf("parent"), running)
        assertFalse(Files.exists(units.resolve(ApplianceSelection.unit("child"))))
        events.clear()
        rejectStart = null
        runtime.update(candidate)
        assertEquals(listOf("stop:parent", "start:parent", "start:child"), events)
        assertEquals(sha256(candidate.resolve("bundle.json")), active())
        events.clear()
        runtime.update(build("remove-stateless", release(3, mapOf("parent" to parent))))
        assertTrue(events.take(2) == listOf("stop:child", "stop:parent"))
        assertFalse(Files.exists(units.resolve(ApplianceSelection.unit("child"))))
        events.clear()
        val data = Files.writeString(site.resolve("state/parent/data"), "retained")
        runtime.update(build("remove-state", release(4, mapOf("other" to process("other")))))
        assertEquals(setOf("other"), running)
        assertEquals("retained", Files.readString(data))
        runtime.update(build("reselect-state", release(5, mapOf("parent" to parent))))
        assertEquals(setOf("parent"), running)
        assertEquals("retained", Files.readString(data))
    }

    private fun release(sequence: Long, selected: Map<String, SelectedService>): SliceBundle {
        val hash = "a".repeat(64)
        val images = selected.mapValues { SliceImage("sha256:$hash", hash) }
        val files = ApplianceSelection.networks(selected) + selected.map { (id, spec) ->
            ApplianceSelection.member(id, spec) to ApplianceSelection.generated(id, spec, hash)
        }
        return SliceBundle(SliceBundle.PROFILE, 2, 1, sequence, images, files, selected)
    }

    private fun fixture(action: Fixture.() -> Unit) {
        val dir = Files.createTempDirectory("p0-selected-test-")
        try { Fixture(dir).action() } finally { dir.toFile().deleteRecursively() }
    }

    private class Fixture(val dir: Path) : SliceHost {
        val site = Files.createDirectory(dir.resolve("site"))
        val units = dir.resolve("units")
        val events = mutableListOf<String>()
        val running = mutableSetOf<String>()
        var rejectStart: String? = null
        init { Files.writeString(site.resolve("site-id"), "daabc797-3cf3-40e6-b6c7-0227ddfa84c0\n") }
        fun active() = Files.readString(site.resolve("active")).trim()
        fun runtime(seed: Path) = SliceRuntime(site, seed, dir.resolve("config"), units, this)
        fun build(name: String, bundle: SliceBundle): Path {
            val target = Files.createDirectory(dir.resolve(name))
            bundle.images.keys.forEach { id -> Files.writeString(target.resolve("$id.oci"), id) }
            Files.write(target.resolve("bundle.json"), bundle.encode())
            return target
        }
        override fun checkSite(site: Path) = Unit
        override fun ownState(state: Path) = Unit
        override fun prepareInitialized(kind: SiteInitializer, state: Path, image: String) {
            check(kind == SiteInitializer.KOPIA_REPOSITORY_V1)
            events += "prepare:${state.fileName}"
        }
        override fun run(vararg args: String) {
            val id = args.last().removePrefix("p0-slice-").removeSuffix(".service")
            when (args[1]) {
                "start" -> { check(rejectStart != id); running.add(id); events += "start:$id" }
                "stop" -> { running.remove(id); events += "stop:$id" }
                "daemon-reload", "-f" -> Unit
                else -> error("unexpected command ${args.toList()}")
            }
        }
        override fun query(vararg args: String): String? = when (args[1]) {
            "list-units" -> running.joinToString("\n") { "p0-slice-$it.service loaded" }
            "image" -> ""
            else -> error("unexpected query ${args.toList()}")
        }
    }
}

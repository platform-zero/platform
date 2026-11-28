package net.datamancy.appliance.runtime

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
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
import net.datamancy.appliance.contracts.SliceSignature
import net.datamancy.appliance.contracts.copyBounded
import net.datamancy.appliance.contracts.sha256

class SelectionRuntimeTest {
    private fun process(name: String, state: Boolean = false, deps: List<String> = emptyList()) = SelectedService(
        "private-$name", 1, deps, ApplianceProcess("/bin/daemon", listOf("--serve"), 64,
            ServiceProbe(ProbeKind.HTTP_200, 8080, "/"), state = state, network = "closed"))
    private val parent = process("parent", state = true)
    private val child = process("child", deps = listOf("parent"))

    @Test fun graphClosureAndSignedGeneratedFilesAreFailClosed() {
        val selected = mapOf("child" to child, "parent" to parent)
        val bundle = release(1, selected)
        assertEquals(listOf("parent", "child"), bundle.order)
        assertEquals(setOf("bundle.json", "bundle.sig", "child.oci", "parent.oci"), bundle.members)
        val unit = ApplianceSelection.unit("child")
        assertFailsWith<IllegalArgumentException> { bundle.copy(files = bundle.files + (unit to (bundle.files.getValue(unit) + "ExecStart=/bin/sh\n"))).checked() }
        assertFailsWith<IllegalArgumentException> { bundle.copy(files = bundle.files + ("outside.conf" to "bad")).checked() }
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(mapOf("child" to child)) }
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(selected + ("parent" to parent.copy(dependencies = listOf("child")))) }
        val p = requireNotNull(child.process)
        for (bad in listOf(p.copy(entrypoint = "/bin/sh"), p.copy(arguments = listOf("%n")), p.copy(config = listOf("../host.conf")), p.copy(network = "different"))) {
            assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(selected + ("child" to child.copy(process = bad))) }
        }
        assertEquals(listOf("worklane"), ApplianceSelection.order(mapOf("worklane" to parent.copy(graphId = "private-keykeeper"))))
        val duplicate = bundle.encode().decodeToString().replace("\"sequence\":1", "\"sequence\":9,\"sequence\":1")
        assertFailsWith<IllegalArgumentException> { SliceBundle.decode(duplicate.encodeToByteArray()) }
    }

    @Test fun imageEnvironmentOptOutIsAClosedRendererEffect() {
        val process = requireNotNull(parent.process)
        val selected = mapOf("parent" to parent.copy(process = process.copy(inheritImageEnvironment = false)))
        val bundle = release(1, selected).checked()
        val unit = ApplianceSelection.unit("parent")
        val text = bundle.files.getValue(unit)
        assertTrue(text.lineSequence().any { it.startsWith("PodmanArgs=") && it.endsWith(" --unsetenv-all") })
        assertFalse("--unsetenv-all" in release(1, mapOf("parent" to parent)).files.getValue(unit))
        assertFailsWith<IllegalArgumentException> {
            bundle.copy(files = bundle.files + (unit to text.replace(" --unsetenv-all", ""))).checked()
        }
    }

    @Test fun initializerBindsRecipeArtifactAndPrivateMounts() {
        val maria = SelectedService("shared-mariadb", 1, emptyList(), ApplianceProcess(
            "/usr/sbin/mariadbd", emptyList(), 384, ServiceProbe(ProbeKind.MARIADB_TLS, 3306),
            state = true, network = "db", inheritImageEnvironment = false, initializer = SiteInitializer.MARIADB_TLS_V1))
        val selected = mapOf("mariadb" to maria)
        assertEquals(listOf("mariadb"), ApplianceSelection.order(selected))
        assertFailsWith<IllegalArgumentException> { release(1, selected).checked() } // wrong OCI
        val image = SliceImage(ApplianceSelection.MARIADB_MANIFEST, ApplianceSelection.MARIADB_IMAGE, "a".repeat(64))
        val unit = ApplianceSelection.generated("mariadb", maria, image.id)
        assertTrue("/state/mariadb/data:/p0/data:rw" in unit && "/state/mariadb/tls:/p0/tls:ro" in unit)
        assertFalse("clients" in unit || "PublishPort" in unit || "skip-grant-tables" in unit)
        release(1, selected).copy(images = mapOf("mariadb" to image),
            files = ApplianceSelection.networks(selected) + (ApplianceSelection.unit("mariadb") to unit)).checked()
        for (malformed in listOf(maria.copy(graphId = "private-other"), maria.copy(process = maria.process!!.copy(state = false)),
            maria.copy(process = maria.process!!.copy(initializer = null)))) {
            assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(mapOf("mariadb" to malformed)) }
        }
    }

    @Test fun openBaoRecipeKeepsAnIsolatedTlsListener() {
        val process = ApplianceProcess("/usr/bin/bao", emptyList(), 512,
            ServiceProbe(ProbeKind.OPENBAO_TLS, 8200), state = true, inheritImageEnvironment = false,
            initializer = SiteInitializer.OPENBAO_RAFT_V1)
        val spec = SelectedService("private-openbao", 1, emptyList(), process)
        val image = SliceImage(ApplianceSelection.OPENBAO_MANIFEST, ApplianceSelection.OPENBAO_IMAGE, "a".repeat(64))
        assertEquals(listOf("openbao"), ApplianceSelection.order(mapOf("openbao" to spec)))
        ApplianceSelection.checkInitializerImage(spec, image.copy(manifest = "sha256:${"f".repeat(64)}", id = "f".repeat(64)))
        val generic = process.copy(initializer = null, probe = ServiceProbe(ProbeKind.HTTP_200, 8200))
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.checkInitializerImage(spec.copy(process = generic), image) }
        for (changed in listOf(process.copy(network = "other"), generic,
            process.copy(arguments = listOf("-dev")), process.copy(inheritImageEnvironment = true))) {
            assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(mapOf("openbao" to spec.copy(process = changed))) }
        }
        val unit = ApplianceSelection.generated("openbao", spec, image.id)
        assertTrue("Network=none\n" in unit && "Exec=server -config=/bao/server.hcl\n" in unit)
        assertTrue("PublishPort=" !in unit && "BAO_TOKEN" !in unit && "BAO_SKIP_VERIFY" !in unit)
    }

    @Test fun torrentRecipeCannotExposeNetworking() {
        val process = ApplianceProcess("/app/qbittorrent-nox", emptyList(), 320, ApplianceSelection.qbittorrentProbe,
            state = true, inheritImageEnvironment = false, initializer = SiteInitializer.QBITTORRENT_LOCAL_V1)
        val spec = SelectedService("private-qbittorrent", 1, emptyList(), process)
        val image = SliceImage(ApplianceSelection.QBITTORRENT_MANIFEST, ApplianceSelection.QBITTORRENT_IMAGE, "a".repeat(64))
        assertEquals(listOf("qbittorrent"), ApplianceSelection.order(mapOf("qbittorrent" to spec)))
        ApplianceSelection.checkInitializerImage(spec, image)
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.checkInitializerImage(parent, image) }
        for (changed in listOf(process.copy(network = "other"), process.copy(initializer = null),
            process.copy(inheritImageEnvironment = true), process.copy(arguments = listOf("--webui-port=8080")))) {
            assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(mapOf("qbittorrent" to spec.copy(process = changed))) }
        }
        val unit = ApplianceSelection.generated("qbittorrent", spec, image.id)
        assertTrue("Network=none\n" in unit && "Entrypoint=/app/qbittorrent-nox\n" in unit && "User=10000:10000\n" in unit)
        assertFalse("PublishPort=" in unit || "operator-password" in unit)
    }

    @Test fun notebookRecipeKeepsTokenOutOfUnitAndHasNoNetworking() {
        val process = ApplianceProcess("/opt/conda/bin/jupyter-lab", emptyList(), 768, ApplianceSelection.notebookProbe,
            state = true, inheritImageEnvironment = false, initializer = SiteInitializer.JUPYTER_NOTEBOOK_LOCAL_V1)
        val spec = SelectedService("private-jupyter-notebook", 1, emptyList(), process)
        val image = SliceImage(ApplianceSelection.NOTEBOOK_MANIFEST, ApplianceSelection.NOTEBOOK_IMAGE, "a".repeat(64))
        assertEquals(listOf("jupyter-notebook"), ApplianceSelection.order(mapOf("jupyter-notebook" to spec)))
        ApplianceSelection.checkInitializerImage(spec, image)
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.checkInitializerImage(parent, image) }
        for (changed in listOf(process.copy(network = "other"), process.copy(initializer = null),
            process.copy(inheritImageEnvironment = true), process.copy(arguments = listOf("--ServerApp.ip=0.0.0.0")))) {
            assertFailsWith<IllegalArgumentException> {
                ApplianceSelection.order(mapOf("jupyter-notebook" to spec.copy(process = changed)))
            }
        }
        val unit = ApplianceSelection.generated("jupyter-notebook", spec, image.id)
        assertTrue("Network=none\n" in unit && "/p0/token:ro\n" in unit && "JUPYTER_TOKEN_FILE=/p0/token" in unit)
        assertFalse("PublishPort=" in unit || "JUPYTER_TOKEN=" in unit)
    }

    @Test fun bookStackAndCacheReserveOnlyTheirTypedSegments() {
        val book = ApplianceProcess("/bin/sh", emptyList(), 512, ApplianceSelection.bookstackProbe,
            state = true, inheritImageEnvironment = false, network = "db", initializer = SiteInitializer.BOOKSTACK_LOCAL_V1)
        val maria = SelectedService("shared-mariadb", 1, emptyList(), ApplianceProcess("/usr/sbin/mariadbd", emptyList(), 384,
            ServiceProbe(ProbeKind.MARIADB_TLS, 3306), state = true, network = "db", inheritImageEnvironment = false,
            initializer = SiteInitializer.MARIADB_TLS_V1))
        val spec = SelectedService("private-bookstack", 1, listOf("mariadb"), book)
        val selected = mapOf("bookstack" to spec, "mariadb" to maria)
        assertEquals(listOf("mariadb", "bookstack"), ApplianceSelection.order(selected))
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(selected - "mariadb") }
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(selected + ("bookstack" to spec.copy(dependencies = emptyList()))) }
        for (segment in listOf("db", "cache")) {
            assertFailsWith<IllegalArgumentException> {
                ApplianceSelection.order(mapOf("parent" to parent.copy(process = parent.process!!.copy(network = segment))))
            }
        }
        val image = SliceImage(ApplianceSelection.BOOKSTACK_MANIFEST, ApplianceSelection.BOOKSTACK_IMAGE, "a".repeat(64))
        ApplianceSelection.checkInitializerImage(spec, image)
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.checkInitializerImage(parent, image) }
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.checkInitializerImage(spec, image.copy(id = "f".repeat(64))) }
        val unit = ApplianceSelection.generated("bookstack", spec, image.id)
        assertTrue("Requires=p0-slice-mariadb.service\n" in unit && "runtime.env:/config/www/.env:ro\n" in unit)
        assertFalse("migration.env" in unit || "admin-password" in unit || "PublishPort=" in unit)
    }

    @Test fun kopiaIsSignedStatefulOperatorTaskAndNeverADaemon() = fixture {
        val p = ApplianceProcess("/bin/kopia", emptyList(), 384, ServiceProbe(ProbeKind.OPERATOR_TASK, 0),
            state = true, inheritImageEnvironment = false, initializer = SiteInitializer.KOPIA_REPOSITORY_V1)
        val spec = SelectedService("reference-kopia", 1, emptyList(), p)
        val image = SliceImage(ApplianceSelection.KOPIA_MANIFEST, ApplianceSelection.KOPIA_IMAGE, "a".repeat(64))
        val selected = mapOf("kopia" to spec, "parent" to parent)
        val task = ApplianceSelection.member("kopia", spec)
        val declaration = ApplianceSelection.generated("kopia", spec, image.id)
        val standard = release(1, selected)
        val valid = standard.copy(images = standard.images + ("kopia" to image), files =
            standard.files - ApplianceSelection.unit("kopia") + (task to declaration)).checked()
        assertEquals("kopia.task", task)
        assertFailsWith<IllegalArgumentException> { valid.copy(files = valid.files + (task to "$declaration\nExec=server")).checked() }
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(selected + ("child" to child.copy(dependencies = listOf("kopia")))) }
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.order(mapOf("kopia" to spec.copy(process = p.copy(network = "db")))) }
        assertFailsWith<IllegalArgumentException> { ApplianceSelection.checkInitializerImage(parent, image) }
        for ((action, result) in listOf("server" to null, "init" to "unexpected", "restore" to "../source", "restore" to null)) {
            assertFailsWith<IllegalArgumentException> { KopiaSite.checkOperation(action, result) }
        }
        KopiaSite.checkOperation("restore", "d".repeat(64))
        val runtime = runtime(build("kopia-seed", valid))
        runtime.boot()
        assertEquals(listOf("prepare:kopia", "start:parent", "ready:parent"), events)
        assertFalse(Files.exists(units.resolve(ApplianceSelection.unit("kopia"))))
        events.clear()
        rejectImage = ApplianceSelection.KOPIA_IMAGE
        assertEquals("admitted Kopia image missing; repair via appliance boot",
            assertFailsWith<IllegalStateException> { runtime.kopia("init", null) }.message)
        assertTrue(events.isEmpty())
        Files.delete(site.resolve("state-owners/kopia"))
        assertFailsWith<IllegalArgumentException> { runtime.kopia("init", null) }
        assertFalse(Files.exists(site.resolve("state-owners/kopia")))
        runtime.update(build("drop-kopia", release(2, mapOf("parent" to parent))))
        assertEquals("Kopia is not in the active signed release",
            assertFailsWith<IllegalArgumentException> { runtime.kopia("init", null) }.message)
    }

    @Test fun measuredArchiveBytesAreExactBoundedAndAbiScoped() = fixture {
        val selected = release(1, mapOf("parent" to parent))
        val name = "parent"
        val image = selected.images.getValue(name)
        image.checkArchiveSize(1024 * SliceBundle.MIB)
        val measured = image.copy(archiveBytes = 6, expandedBytes = 200)
        assertEquals(measured, selected.copy(images = mapOf(name to measured)).checked().images.getValue(name))
        measured.checkArchiveSize(6)
        assertFailsWith<IllegalArgumentException> { measured.checkArchiveSize(5) }
        for (wrong in listOf(measured.copy(expandedBytes = null), measured.copy(archiveBytes = SliceBundle.MAX_LARGE_OCI + 1))) {
            assertFailsWith<IllegalArgumentException> { selected.copy(images = mapOf(name to wrong)).checked() }
        }
        val large = (1..6).associate {
            val spec = process("large-$it")
            "large-$it" to spec.copy(process = spec.process!!.copy(memoryMiB = 4096))
        }
        val manyImages = release(1, large)
        manyImages.copy(images = manyImages.images.mapValues {
            it.value.copy(archiveBytes = SliceBundle.MAX_LARGE_OCI, expandedBytes = SliceBundle.MAX_EXPANDED_OCI)
        }).checked()
        val source = Files.writeString(dir.resolve("input"), "bounded streaming fixture")
        assertFailsWith<IllegalArgumentException> { copyBounded(source, dir.resolve("output"), 5) }
        assertFailsWith<IllegalArgumentException> { sha256(source, 5) }
    }

    @Test fun interruptedCustodyRefusesRegenerationAndCleanupDoesNotFollowLinks() = fixture {
        val state = dir.resolve("test")
        val orphan = Files.createDirectory(dir.resolve(".test-incomplete-held"))
        val outside = Files.writeString(dir.resolve("outside"), "retain")
        Files.createSymbolicLink(orphan.resolve("link"), outside)
        assertFailsWith<IllegalArgumentException> { SiteCustody.prepare(state, "v1\n", { error("must not validate") }) {
            error("must not initialize")
        } }
        SiteCustody.deleteUnfollowed(orphan)
        assertEquals("retain", Files.readString(outside))
        assertFalse(Files.exists(orphan))
        assertFailsWith<IllegalArgumentException> { SiteCustody.prepare(state, "v1\n", { error("must not validate") }) {
            throw IllegalArgumentException("fixture provisioning failure")
        } }
        assertFalse(Files.exists(state))
        Files.list(dir).use { paths -> assertFalse(paths.anyMatch { it.fileName.toString().startsWith(".test-incomplete-") }) }
    }

    @Test fun readinessOrdersActivationAndRollsBackSelectedArtifacts() = fixture {
        val seed = build("seed", release(1, mapOf("parent" to parent)))
        val runtime = runtime(seed)
        runtime.boot()
        val original = active()
        rejectReady = "child"
        val candidate = build("candidate", release(2, mapOf("parent" to parent, "child" to child)))
        assertFailsWith<IllegalStateException> { runtime.update(candidate) }
        assertEquals(original, active())
        assertEquals(setOf("parent"), running)
        assertFalse(Files.exists(units.resolve(ApplianceSelection.unit("child"))))
        events.clear()
        rejectReady = null
        runtime.update(candidate)
        assertEquals(listOf("stop:parent", "start:parent", "ready:parent", "start:child", "ready:child"), events)
        assertEquals(sha256(candidate.resolve("bundle.json")), active())
        events.clear()
        runtime.update(build("remove-stateless", release(3, mapOf("parent" to parent))))
        assertTrue(events.take(2) == listOf("stop:child", "stop:parent"))
        assertFalse(Files.exists(units.resolve(ApplianceSelection.unit("child"))))
        events.clear()
        val data = Files.writeString(site.resolve("state/parent/data"), "retained")
        val marker = Files.readString(site.resolve("state-owners/parent"))
        runtime.update(build("remove-state", release(4, mapOf("other" to process("other")))))
        assertEquals(setOf("other"), running)
        assertEquals("retained", Files.readString(data))
        assertEquals(marker, Files.readString(site.resolve("state-owners/parent")))
        val changed = parent.copy(process = parent.process!!.copy(arguments = listOf("--changed")))
        assertFailsWith<IllegalArgumentException> {
            runtime.update(build("different-owner", release(5, mapOf("parent" to changed))))
        }
        assertEquals(setOf("other"), running)
        runtime.update(build("reselect-state", release(5, mapOf("parent" to parent))))
        assertEquals(setOf("parent"), running)
        assertEquals("retained", Files.readString(data))
    }

    private fun release(sequence: Long, selected: Map<String, SelectedService>): SliceBundle {
        val hash = "a".repeat(64)
        val images = selected.mapValues { SliceImage("sha256:$hash", hash, hash) }
        val files = ApplianceSelection.networks(selected) + selected.map { (id, spec) ->
            ApplianceSelection.unit(id) to ApplianceSelection.generated(id, spec, hash)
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
        var rejectReady: String? = null
        var rejectImage: String? = null
        private val key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        private val public = Files.write(dir.resolve("public"), key.public.encoded)
        private val private = Files.write(dir.resolve("private"), key.private.encoded)
        init { Files.writeString(site.resolve("site-id"), "daabc797-3cf3-40e6-b6c7-0227ddfa84c0\n") }
        fun active() = Files.readString(site.resolve("active")).trim()
        fun runtime(seed: Path) = SliceRuntime(site, public, seed, dir.resolve("config"), units, this)
        fun build(name: String, bundle: SliceBundle): Path {
            val target = Files.createDirectory(dir.resolve(name))
            val images = bundle.images.mapValues { (id, image) ->
                image.copy(archiveSha256 = sha256(Files.writeString(target.resolve("$id.oci"), id)))
            }
            val bytes = bundle.copy(images = images).encode()
            Files.write(target.resolve("bundle.json"), bytes)
            Files.write(target.resolve("bundle.sig"), SliceSignature.sign(bytes, private))
            return target
        }
        override fun checkSite(site: Path) = Unit
        override fun ownState(state: Path) = Unit
        override fun prepareInitialized(kind: SiteInitializer, state: Path) {
            check(kind == SiteInitializer.KOPIA_REPOSITORY_V1)
            events += "prepare:${state.fileName}"
        }
        override fun ready(id: String, probe: ServiceProbe) {
            events += "ready:$id"
            check(rejectReady != id)
        }
        override fun run(vararg args: String) {
            val id = args.last().removePrefix("p0-slice-").removeSuffix(".service")
            when (args[1]) {
                "start" -> { running.add(id); events += "start:$id" }
                "stop" -> { running.remove(id); events += "stop:$id" }
                "is-active" -> check(id in running)
                "daemon-reload", "-f" -> Unit
                else -> error("unexpected command ${args.toList()}")
            }
        }
        override fun query(vararg args: String): String? = when (args[1]) {
            "list-units" -> running.joinToString("\n") { "p0-slice-$it.service loaded" }
            "image" -> {
                val id = args.last()
                val manifest = if (id == ApplianceSelection.KOPIA_IMAGE) ApplianceSelection.KOPIA_MANIFEST else "sha256:$id"
                if (id == rejectImage) null else "$manifest $id linux amd64"
            }
            else -> error("unexpected query ${args.toList()}")
        }
    }
}

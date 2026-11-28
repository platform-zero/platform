package net.datamancy.appliance.runtime

import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFilePermissions
import net.datamancy.appliance.contracts.ApplianceSelection
import net.datamancy.appliance.contracts.SiteInitializer
import net.datamancy.appliance.contracts.SliceBundle

private fun regular(path: Path): Path = path.also {
    require(Files.isRegularFile(it, NOFOLLOW_LINKS)) { "not a regular file: $it" }
}

private fun child(dir: Path, name: String): Path {
    val part = Path.of(name)
    require(!part.isAbsolute && part.parent == null && name !in setOf("", ".", "..")) { "not a path component: $name" }
    return dir.resolve(part)
}

private data class LocalBundle(
    val directory: Path,
    private val bytes: ByteArray = Files.newInputStream(directory.resolve(SliceBundle.MANIFEST), NOFOLLOW_LINKS).use { it.readAllBytes() },
    val bundle: SliceBundle = SliceBundle.decode(bytes),
) {
    val id = java.security.MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()

    fun archive(service: String): Path = child(directory, "$service.oci")

    fun copyTo(dest: Path) {
        Files.write(dest.resolve(SliceBundle.MANIFEST), bytes)
        for (service in bundle.images.keys) {
            val src = archive(service)
            Files.newInputStream(src, NOFOLLOW_LINKS).use { Files.copy(it, dest.resolve(src.fileName)) }
        }
    }
}

internal fun reportSlice(path: Path) {
    val release = LocalBundle(path)
    println("${release.bundle.profile} sequence=${release.bundle.sequence} manifest=${release.id}")
}

internal fun stageSeed(source: Path, output: Path) {
    require(!Files.exists(output, NOFOLLOW_LINKS)) { "seed output already exists" }
    val release = LocalBundle(source)
    val temp = Files.createTempDirectory(output.toAbsolutePath().parent, ".p0-seed-")
    try {
        release.copyTo(temp)
        Files.move(temp, output, ATOMIC_MOVE)
        println("${release.bundle.profile} sequence=${release.bundle.sequence} manifest=${release.id} runtimeAbi=${release.bundle.runtimeAbi}")
    } finally {
        temp.toFile().deleteRecursively()
    }
}

/** Fixed production guest paths; no controller configuration, discovery, or remote execution. */
internal val sliceRuntime = SliceRuntime(
    Path.of("/var/lib/p0"), Path.of("/usr/share/p0/seed"),
    Path.of("/run/p0-slice"), Path.of("/run/containers/systemd/p0-slice"), GuestHost,
)

internal interface SliceHost {
    fun checkSite(site: Path)
    fun ownState(state: Path)
    fun prepareInitialized(kind: SiteInitializer, state: Path, image: String) { error("guest initializer unavailable: $kind") }
    fun beforeStartInitialized(kind: SiteInitializer, state: Path, bundle: SliceBundle) = Unit
    fun run(vararg args: String)
    fun query(vararg args: String): String?
}

internal class SliceRuntime(
    private val site: Path,
    private val seed: Path,
    private val config: Path,
    private val units: Path,
    private val host: SliceHost,
) {
    private val slots = site.resolve("bundles")
    private val pointer = site.resolve("active")

    fun boot() = locked {
        val active = active()
        if (active == null) activateNew(stage(LocalBundle(seed)), null)
        else {
            importImages(active)
            start(active, null)
            println("active sequence=${active.bundle.sequence} manifest=${active.id}")
        }
    }

    fun update(path: Path) = locked {
        val old = active()
        val candidate = LocalBundle(path)
        if (candidate.id == old?.id) {
            println("bundle already active: ${candidate.id}")
            return@locked
        }
        activateNew(stage(candidate), old)
    }

    fun kopia(operation: String, objectId: String?) {
        locked {
            val release = checkNotNull(active()) { "no active release" }
            val task = release.bundle.descriptors["kopia"]
            require(task != null && ApplianceSelection.operatorTask(task)) { "Kopia is not in the active release" }
            val state = site.resolve("state/kopia")
            KopiaSite.execute(state, release.bundle.images.getValue("kopia").id, operation, objectId, System.`in`, System.out)
        }
    }

    private fun locked(action: () -> Unit) {
        host.checkSite(site)
        FileChannel.open(site.resolve(".lock"), CREATE, WRITE, NOFOLLOW_LINKS).use { channel ->
            channel.lock().use {
                directory(slots)
                action()
            }
        }
    }

    private fun active(): LocalBundle? {
        if (!Files.exists(pointer, NOFOLLOW_LINKS)) return null
        val id = Files.newInputStream(pointer, NOFOLLOW_LINKS).use { it.readAllBytes() }.decodeToString().trim()
        return LocalBundle(child(slots, id))
    }

    private fun stage(source: LocalBundle): LocalBundle {
        val target = slots.resolve(source.id)
        if (Files.exists(target, NOFOLLOW_LINKS)) return source.copy(directory = target)
        val temp = Files.createTempDirectory(slots, ".incoming-")
        try {
            source.copyTo(temp)
            Files.move(temp, target, ATOMIC_MOVE)
            return source.copy(directory = target)
        } finally {
            temp.toFile().deleteRecursively()
        }
    }

    private fun importImages(release: LocalBundle) {
        for ((name, image) in release.bundle.images) {
            if (host.query("/usr/bin/podman", "image", "exists", image.id) == null)
                host.run("/usr/bin/podman", "pull", "--quiet", "oci-archive:${release.archive(name)}")
        }
    }

    private fun activateNew(candidate: LocalBundle, old: LocalBundle?) {
        importImages(candidate) // Keep the old services running if the import itself fails.
        val next = Files.createTempFile(site, ".active-", ".tmp")
        try {
            Files.writeString(next, "${candidate.id}\n")
            host.run("/usr/bin/sync", "-f", site.toString())
            try {
                start(candidate, old)
                Files.move(next, pointer, ATOMIC_MOVE, REPLACE_EXISTING)
            } catch (failure: Exception) {
                try {
                    if (old != null) {
                        importImages(old)
                        start(old, candidate)
                    } else {
                        stop(daemons(candidate.bundle).asReversed())
                        clearGenerated()
                        host.run("/usr/bin/systemctl", "daemon-reload")
                    }
                } catch (rollback: Exception) {
                    failure.addSuppressed(rollback)
                    System.err.println("P0 activation rollback failed; inspect the journal and reconcile with p0-runtime boot")
                }
                throw failure
            }
            // The rename is the commit point. A sync failure is not a reason to run different units than the pointer.
            host.run("/usr/bin/sync", "-f", site.toString())
            println("active sequence=${candidate.bundle.sequence} manifest=${candidate.id}")
        } finally {
            Files.deleteIfExists(next)
        }
    }

    private fun daemons(bundle: SliceBundle) = bundle.order.filterNot { ApplianceSelection.operatorTask(bundle.descriptors.getValue(it)) }

    private fun stop(ids: List<String>) {
        if (ids.isEmpty()) return
        val services = ids.distinct().map(ApplianceSelection::service)
        val listing = checkNotNull(host.query(
            "/usr/bin/systemctl", "list-units", "--all", "--no-legend", "--plain", "--no-pager", *services.toTypedArray(),
        )) { "cannot enumerate loaded slice units" }
        val loaded = listing.lineSequence().map { it.trimStart().substringBefore(' ') }.toSet()
        services.filter { it in loaded }.forEach { host.run("/usr/bin/systemctl", "stop", it) }
    }

    private fun directory(path: Path, parents: Boolean = false) {
        if (!Files.exists(path, NOFOLLOW_LINKS)) {
            if (parents) Files.createDirectories(path) else Files.createDirectory(path)
        }
        require(Files.isDirectory(path, NOFOLLOW_LINKS)) { "not a managed directory: $path" }
    }

    private fun clearGenerated() {
        for (dir in listOf(config, units)) {
            directory(dir, parents = true)
            Files.list(dir).use { entries -> entries.forEach { file -> Files.delete(regular(file)) } }
        }
    }

    private fun start(release: LocalBundle, previous: LocalBundle?) {
        val bundle = release.bundle
        val runnable = daemons(bundle)
        stop(previous?.bundle?.let(::daemons).orEmpty().asReversed() + runnable.asReversed())
        clearGenerated()
        for ((id, spec) in bundle.descriptors) {
            if (!ApplianceSelection.ownsState(id, spec)) continue
            val root = site.resolve("state").also { directory(it) }
            val state = child(root, id)
            val initializer = spec.process?.initializer
            if (initializer == null) {
                directory(state)
                host.ownState(state)
            } else host.prepareInitialized(initializer, state, bundle.images.getValue(id).id)
        }
        for ((name, text) in bundle.files) {
            val dir = if (name.endsWith(".container") || name.endsWith(".network")) units else config
            val file = Files.writeString(child(dir, name), text, java.nio.file.StandardOpenOption.CREATE_NEW, WRITE)
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"))
        }
        host.run("/usr/bin/systemctl", "daemon-reload")
        for (id in runnable) {
            val service = ApplianceSelection.service(id)
            bundle.descriptors.getValue(id).process?.initializer?.let { kind ->
                host.beforeStartInitialized(kind, child(site.resolve("state"), id), bundle)
            }
            host.run("/usr/bin/systemctl", "start", service)
        }
    }
}

private object GuestHost : SliceHost {
    private val privateDirectory = PosixFilePermissions.fromString("rwx------")

    override fun checkSite(site: Path) {
        run("/usr/bin/mountpoint", "-q", site.toString())
    }

    override fun ownState(state: Path) {
        require(Files.isDirectory(state, NOFOLLOW_LINKS))
        Files.setAttribute(state, "unix:uid", 10000, NOFOLLOW_LINKS)
        Files.setAttribute(state, "unix:gid", 10000, NOFOLLOW_LINKS)
        Files.setPosixFilePermissions(state, privateDirectory)
    }

    override fun prepareInitialized(kind: SiteInitializer, state: Path, image: String) = when (kind) {
        SiteInitializer.MARIADB_TLS_V1 -> MariaSite.prepare(state, image)
        SiteInitializer.DONETICK_LOCAL_V1 -> DonetickSite.prepare(state)
        SiteInitializer.SEARXNG_CORPUS_V1 -> SearchSite.prepare(state, image)
        SiteInitializer.HOMEASSISTANT_LOCAL_V1 -> HomeSite.prepare(state)
        SiteInitializer.OPENBAO_RAFT_V1 -> OpenBaoSite.prepare(state)
        SiteInitializer.KOPIA_REPOSITORY_V1 -> KopiaSite.prepare(state)
        SiteInitializer.QBITTORRENT_LOCAL_V1 -> QbittorrentSite.prepare(state)
        SiteInitializer.JUPYTER_NOTEBOOK_LOCAL_V1 -> NotebookSite.prepare(state)
        SiteInitializer.VALKEY_CONSUMERS_V1 -> ValkeyConsumers.prepare(state)
        SiteInitializer.BOOKSTACK_LOCAL_V1 -> BookStackSite.prepare(state)
        SiteInitializer.CROWDSEC_LOCAL_V1 -> CrowdSecSite.prepare(state, image)
    }

    override fun beforeStartInitialized(kind: SiteInitializer, state: Path, bundle: SliceBundle) {
        if (kind == SiteInitializer.BOOKSTACK_LOCAL_V1) {
            val id = state.fileName.toString()
            val network = bundle.descriptors.getValue(id).process?.network?.let(ApplianceSelection::network) ?: "none"
            BookStackSite.migrate(state, bundle.images.getValue(id).id, bundle.images.getValue("mariadb").id, network)
        }
    }

    override fun run(vararg args: String) {
        val pull = args.size >= 2 && args[0] == "/usr/bin/podman" && args[1] == "pull"
        val scratch = if (pull) Files.createTempDirectory(Path.of("/var/lib/p0"), ".oci-import-") else null
        try {
            val builder = ProcessBuilder(*args).inheritIO()
            if (scratch != null) builder.environment()["TMPDIR"] = scratch.toString()
            val status = builder.start().waitFor()
            check(status == 0) { "command failed ($status): ${args.joinToString(" ")}" }
        } finally {
            if (scratch != null) SiteCustody.deleteUnfollowed(scratch)
        }
    }

    override fun query(vararg args: String): String? {
        val process = ProcessBuilder(*args).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        val text = process.inputStream.bufferedReader().use { it.readText() }.trim()
        return text.takeIf { process.waitFor() == 0 }
    }
}
